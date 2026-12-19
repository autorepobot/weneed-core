// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::fingerprint::parse_native_browser_fingerprint;
use crate::json::JsonObject;
use crate::tls::KtlsPlan;
use crate::{
    AddressPlan, BrowserFingerprint, ConfigError, ConfigWarning, RawTlsOptions, RawTlsServerPlan,
    ServerCertEntryPlan, StreamNetwork, StreamSecurityPlan, TlsVersions,
};

use super::certificates::Certificates;
use super::dns::DnsReferences;
use super::rules::{nonempty_array, string};
use super::xhttp::{VersionSelection, XhttpHttpVersion, XhttpVersions};
use super::{
    empty_object, invalid, missing, optional_bool, optional_string, required, required_string,
    take_object, wrong_type,
};

mod ech;
mod reality;
mod trust;

pub(in crate::native) use ech::{
    ClientEchContext, ClientEchFlags, hostname, native_fingerprint_name, parse_client_ech,
    parse_client_hello_overrides, parse_key_log_file, parse_ktls, parse_server_tls_common_extras,
    validate_and_finalize_client_hello_overrides, validate_and_warn_fingerprint_override,
    warn_pq_vision_bypass,
};
pub(super) use reality::{resolve_reality_server_detours, validate_reality_server_post_compile};
use reality::reality_with_default;
pub(in crate::native) use trust::json_trust_has_nameless_anchor;
pub(super) use trust::{ClientVerificationOptions, parse_client_verification_fields};

#[derive(Clone, Copy)]
pub(super) enum Role<'a> {
    Server,
    Client(&'a crate::OutboundServerEndpointPlan),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DnsServerTlsProtocol {
    Dot,
    Doh,
    Doq,
    Doh3,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RawProxyInboundKind {
    Http,
    Socks,
    Mixed,
    AnyTls,
}

fn take_effective_security_type(
    security: &mut JsonObject,
    require_explicit: bool,
) -> Result<String, ConfigError> {
    let type_path = security.field_path("type");
    if require_explicit {
        return required_string(security, "type");
    }
    match optional_string(security, "type")? {
        None => Ok("none".to_owned()),
        Some(value) if value.is_empty() => Err(invalid(type_path, "security type must be non-empty")),
        Some(value) => Ok(value),
    }
}

fn forbid_none_security_settings(settings: Option<&JsonObject>) -> Result<(), ConfigError> {
    if let Some(settings) = settings {
        return Err(invalid(
            settings.path(),
            "security.settings is forbidden when security.type is \"none\"",
        ));
    }
    Ok(())
}

fn forbid_none_security_extras(
    has_handshake_timeout: bool,
    hs_path: &str,
    settings: Option<&JsonObject>,
) -> Result<(), ConfigError> {
    if has_handshake_timeout {
        return Err(invalid(
            hs_path,
            "handshakeTimeoutSecs is forbidden when security.type is \"none\"",
        ));
    }
    forbid_none_security_settings(settings)
}

#[allow(
    clippy::too_many_lines,
    reason = "parses none/tls/reality proxy inbound security and transport-specific ALPN validation"
)]
pub(super) fn parse_proxy_inbound_security(
    object: &mut JsonObject,
    kind: RawProxyInboundKind,
    certificates: &mut Certificates<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<crate::StreamPlan>, Option<u64>), ConfigError> {
    let Some(mut security) = take_object(object, "security")? else {
        return Ok((None, None));
    };
    let hs_path = security.field_path("handshakeTimeoutSecs");
    let handshake_timeout_secs =
        super::connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let sec_type_path = security.field_path("type");
    let sec_type = take_effective_security_type(&mut security, false)?;
    let settings_path = security.field_path("settings");
    let settings = take_object(&mut security, "settings")?;
    security.finish()?;
    match sec_type.as_str() {
        "none" => {
            forbid_none_security_extras(
                handshake_timeout_secs.is_some(),
                &hs_path,
                settings.as_ref(),
            )?;
            Ok((None, None))
        }
        "reality" => {
            let settings = settings.unwrap_or_else(|| empty_object(settings_path));
            let plan = reality_with_default(
                settings,
                Role::Server,
                None,
                certificates.directory(),
                certificates.tun_platform(),
                false,
                warnings,
            )?;
            let mut stream = crate::StreamPlan::native(
                crate::stream::NativeTransport::Tcp(None),
                StreamSecurityPlan::Reality(plan),
            );
            if let Some(secs) = handshake_timeout_secs {
                stream = stream.with_handshake_timeout_secs(Some(secs));
            }
            Ok((Some(stream), handshake_timeout_secs))
        }
        "tls" => {
            let mut settings = settings.unwrap_or_else(|| empty_object(settings_path));
            let alpn_path = settings.field_path("alpn");
            let provided_alpn = settings.take_exact("alpn");
            let alpn_value = match kind {
                RawProxyInboundKind::Http => match provided_alpn {
                    None => Value::Array(vec![Value::from("http/1.1")]),
                    Some(Value::Array(tokens))
                        if tokens.is_empty()
                            || matches!(tokens.as_slice(), [one] if one.as_str() == Some("http/1.1")) =>
                    {
                        Value::Array(tokens)
                    }
                    Some(Value::Array(_)) => {
                        return Err(invalid(
                            alpn_path,
                            "HTTP TLS inbound ALPN must be [\"http/1.1\"] or []",
                        ));
                    }
                    Some(_) => {
                        return Err(super::wrong_type(alpn_path, "array"));
                    }
                },
                RawProxyInboundKind::Mixed => match provided_alpn {
                    None => Value::Array(Vec::new()),
                    Some(Value::Array(tokens))
                        if tokens.is_empty()
                            || matches!(tokens.as_slice(), [one] if one.as_str() == Some("http/1.1")) =>
                    {
                        Value::Array(tokens)
                    }
                    Some(Value::Array(_)) => {
                        return Err(invalid(
                            alpn_path,
                            "Mixed TLS inbound ALPN must be [\"http/1.1\"] or []",
                        ));
                    }
                    Some(_) => {
                        return Err(super::wrong_type(alpn_path, "array"));
                    }
                },
                RawProxyInboundKind::Socks | RawProxyInboundKind::AnyTls => match provided_alpn {
                    None => Value::Array(Vec::new()),
                    Some(val @ Value::Array(_)) => val,
                    Some(_) => {
                        return Err(super::wrong_type(alpn_path, "array"));
                    }
                },
            };
            let min_explicit = settings.get_exact("minVersion").is_some();
            let mut options = tls_options(&mut settings, StreamNetwork::Tcp, None)?;
            let server_extras = parse_server_tls_common_extras(
                &mut settings,
                &mut options.versions,
                min_explicit,
                false,
                certificates.directory(),
                warnings,
            )?;
            let client_auth =
                super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
            let (entries, inplace_acme_tags) = server_entries(&mut settings, certificates)?;
            settings.finish()?;
            let plan = crate::TlsPlan::native_server_entries(
                crate::tls::parse_raw_alpn_value(Some(alpn_value), &alpn_path)?,
                entries,
                inplace_acme_tags,
            )
            .with_raw_options(options)
            .with_client_auth(client_auth);
            let plan = server_extras.apply_to(plan);
            let mut stream = crate::StreamPlan::native(
                crate::stream::NativeTransport::Tcp(None),
                StreamSecurityPlan::Tls(plan),
            );
            if let Some(secs) = handshake_timeout_secs {
                stream = stream.with_handshake_timeout_secs(Some(secs));
            }
            Ok((Some(stream), handshake_timeout_secs))
        }
        _ => Err(invalid(sec_type_path, "expected security none, tls or reality")),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RawProxyOutboundKind {
    Http { h2: bool },
    Socks,
    AnyTls,
}

#[derive(Clone, Copy)]
pub(super) struct ProxyOutboundSecurityOptions {
    pub(super) kind: RawProxyOutboundKind,
    pub(super) default_fingerprint: Option<BrowserFingerprint>,
    pub(super) has_detour: bool,
}

#[allow(
    clippy::too_many_lines,
    reason = "parses none/tls/reality proxy outbound security with role, DNS, fingerprint, and detour context"
)]
pub(super) fn parse_proxy_outbound_security(
    object: &mut JsonObject,
    endpoint: &crate::OutboundServerEndpointPlan,
    opts: ProxyOutboundSecurityOptions,
    certificates: &mut Certificates<'_>,
    dns: &mut DnsReferences,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<crate::StreamPlan>, Option<u64>), ConfigError> {
    let ProxyOutboundSecurityOptions {
        kind,
        default_fingerprint,
        has_detour,
    } = opts;
    let Some(mut security) = take_object(object, "security")? else {
        if matches!(kind, RawProxyOutboundKind::AnyTls) {
            return Err(super::missing(object, "security"));
        }
        return Ok((None, None));
    };
    let hs_path = security.field_path("handshakeTimeoutSecs");
    let handshake_timeout_secs =
        super::connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let sec_type_path = security.field_path("type");
    let sec_type = take_effective_security_type(
        &mut security,
        matches!(kind, RawProxyOutboundKind::AnyTls),
    )?;
    let settings_path = security.field_path("settings");
    let settings = take_object(&mut security, "settings")?;
    security.finish()?;
    match sec_type.as_str() {
        "none" => {
            forbid_none_security_extras(
                handshake_timeout_secs.is_some(),
                &hs_path,
                settings.as_ref(),
            )?;
            Ok((None, None))
        }
        "reality" => {
            let settings = settings.unwrap_or_else(|| empty_object(settings_path));
            let plan = reality_with_default(
                settings,
                Role::Client(endpoint),
                default_fingerprint,
                certificates.directory(),
                certificates.tun_platform(),
                has_detour,
                warnings,
            )?;
            let mut stream = crate::StreamPlan::native(
                crate::stream::NativeTransport::Tcp(None),
                StreamSecurityPlan::Reality(plan),
            );
            if let Some(secs) = handshake_timeout_secs {
                stream = stream.with_handshake_timeout_secs(Some(secs));
            }
            Ok((Some(stream), handshake_timeout_secs))
        }
        "tls" => {
            let mut settings = settings.unwrap_or_else(|| empty_object(settings_path));
            let fingerprint_path = settings.field_path("fingerprint");
            let alpn_path = settings.field_path("alpn");
            let provided_alpn = settings.take_exact("alpn");
            let explicit_alpn = provided_alpn.is_some();
            let alpn_value = match provided_alpn {
                Some(val) => val,
                None => match kind {
                    RawProxyOutboundKind::Http { h2: false } => {
                        Value::Array(vec![Value::from("http/1.1")])
                    }
                    RawProxyOutboundKind::Http { h2: true }
                    | RawProxyOutboundKind::Socks
                    | RawProxyOutboundKind::AnyTls => {
                        Value::Array(vec![Value::from("h2"), Value::from("http/1.1")])
                    }
                },
            };
            if endpoint.is_unix()
                && settings.get_exact("serverName").is_none()
                && settings.get_exact("verifyServerNames").is_none()
                && settings.get_exact("insecure").and_then(Value::as_bool) != Some(true)
                && !json_trust_has_nameless_anchor(settings.get_exact("trust"))
            {
                return Err(invalid(
                    settings.field_path("serverName"),
                    "Unix outbound TLS requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
                ));
            }
            let mut overrides = parse_client_hello_overrides(&mut settings)?;
            let min_explicit = settings.get_exact("minVersion").is_some();
            let mut options = tls_options(&mut settings, StreamNetwork::Tcp, None)?;
            validate_and_finalize_client_hello_overrides(
                &mut options.versions,
                min_explicit,
                &mut overrides,
                warnings,
            )?;
            let alpn = parse_native_alpn_value(alpn_value, &alpn_path)?;
            if explicit_alpn {
                match kind {
                    RawProxyOutboundKind::Http { h2: false }
                        if !alpn.is_empty() && !alpn.iter().any(|t| t.as_ref() == "http/1.1") =>
                    {
                        return Err(invalid(
                            &alpn_path,
                            "HTTP/1.1 TLS outbound ALPN must include \"http/1.1\" or be []",
                        ));
                    }
                    RawProxyOutboundKind::Http { h2: true }
                        if alpn.is_empty() || !alpn.iter().any(|t| t.as_ref() == "h2") =>
                    {
                        return Err(invalid(
                            &alpn_path,
                            "HTTP/2 TLS outbound ALPN must be non-empty and include \"h2\"",
                        ));
                    }
                    _ => {}
                }
            }
            let ech_obj = take_object(&mut settings, "ech")?;
            // Real ECH composes with chrome/firefox/golang/randomized, so the global
            // default fingerprint is inherited like for any other TLS outbound; an inherited
            // value that cannot carry ECH (safari) fails closed in parse_client_ech.
            let fingerprint_inherited = settings.get_exact("fingerprint").is_none()
                && default_fingerprint.is_some();
            let inherited_fp = default_fingerprint;
            let default_addr = endpoint.network().map(|(server, _)| server.as_text());
            let ver = parse_client_verification_fields(
                &mut settings,
                certificates,
                &ClientVerificationOptions {
                    directory_override: None,
                    default_server_name: default_addr.as_deref(),
                    fallback_verify_address: default_addr.as_deref(),
                    allow_disable_sni: true,
                    insecure_warning_message: Some(
                        "high severity: proxy outbound disables TLS certificate verification",
                    ),
                },
                warnings,
            )?;
            let fp = take_native_fingerprint(&mut settings, inherited_fp)?;
            let ktls = parse_ktls(
                &mut settings,
                has_detour,
                endpoint.is_unix(),
                warnings,
            )?;
            let key_log_file =
                parse_key_log_file(&mut settings, certificates.directory(), warnings)?;
            settings.finish()?;
            warn_browser_alpn_deviation(fp, explicit_alpn, &alpn, &alpn_path, warnings);
            let mut plan =
                crate::TlsPlan::native_client(ver.server_name.unwrap_or_default(), alpn, fp)
                    .with_raw_options(options)
                    .with_live_client_options(ver.trust_auto_reload, ver.client_cert)
                    .with_client_verification(
                        ver.insecure,
                        ver.disable_sni,
                        ver.verify_server_names,
                        ver.trust,
                    )
                    .with_client_hello_overrides(
                        overrides.disable_pq_key_exchange,
                        overrides.key_exchange_groups.clone(),
                        overrides.tls12_cipher_suites.clone(),
                    )
                    .with_client_ktls(ktls)
                    .with_client_key_log_file(key_log_file);
            if let Some(fp) = plan.fingerprint() {
                validate_and_warn_fingerprint_override(
                    fp,
                    options.versions,
                    &overrides,
                    &fingerprint_path,
                    warnings,
                )?;
            }
            let ech = ech_obj
                .map(|obj| {
                    parse_client_ech(
                        obj,
                        ClientEchContext {
                            directory: certificates.directory(),
                            effective_sni: plan.server_name(),
                            fingerprint: plan.fingerprint(),
                            dns: Some(dns),
                            flags: ClientEchFlags::empty()
                                .with(
                                    ClientEchFlags::SUPPORTS_TLS13_MAX,
                                    options.versions != TlsVersions::Tls12,
                                )
                                .with(
                                    ClientEchFlags::FINGERPRINT_INHERITED,
                                    fingerprint_inherited,
                                )
                                .with(ClientEchFlags::HAS_DETOUR, has_detour)
                                .with(ClientEchFlags::DISABLE_SNI, ver.disable_sni),
                        },
                        warnings,
                    )
                })
                .transpose()?
                .flatten();
            plan = plan.with_client_ech(ech);
            let mut stream = crate::StreamPlan::native(
                crate::stream::NativeTransport::Tcp(None),
                StreamSecurityPlan::Tls(plan),
            );
            if let Some(secs) = handshake_timeout_secs {
                stream = stream.with_handshake_timeout_secs(Some(secs));
            }
            Ok((Some(stream), handshake_timeout_secs))
        }
        _ => Err(invalid(sec_type_path, "expected security none, tls or reality")),
    }
}

pub(super) fn dns_server_tls(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    protocol: DnsServerTlsProtocol,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<RawTlsServerPlan>, Option<u64>), ConfigError> {
    let Some(mut security) = take_object(object, "security")? else {
        return match protocol {
            DnsServerTlsProtocol::Dot | DnsServerTlsProtocol::Doq | DnsServerTlsProtocol::Doh3 => Err(missing(object, "security")),
            DnsServerTlsProtocol::Doh => Ok((None, None)),
        };
    };
    let hs_path = security.field_path("handshakeTimeoutSecs");
    let handshake_timeout =
        super::connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let type_path = security.field_path("type");
    let kind = take_effective_security_type(&mut security, false)?;
    let settings_path = security.field_path("settings");
    let settings = take_object(&mut security, "settings")?;
    security.finish()?;
    if kind == "none" && protocol == DnsServerTlsProtocol::Doh {
        forbid_none_security_extras(handshake_timeout.is_some(), &hs_path, settings.as_ref())?;
        return Ok((None, None));
    }
    if kind != "tls" {
        return Err(invalid(type_path, match protocol {
            DnsServerTlsProtocol::Dot => "DoT requires TLS security",
            DnsServerTlsProtocol::Doh => "DoH requires none or TLS security",
            DnsServerTlsProtocol::Doq => "DoQ requires TLS security",
            DnsServerTlsProtocol::Doh3 => "DoH3 requires TLS security",
        }));
    }
    let mut settings = settings.unwrap_or_else(|| empty_object(settings_path));
    let (offered, message): (&[&str], _) = match protocol {
        DnsServerTlsProtocol::Dot => (&["dot"], "DoT ALPN must be [\"dot\"] or []"),
        DnsServerTlsProtocol::Doh => (&["h2", "http/1.1"], "DoH ALPN requires h2, http/1.1 or both"),
        DnsServerTlsProtocol::Doq => (&["doq"], "DoQ ALPN must be [\"doq\"]"),
        DnsServerTlsProtocol::Doh3 => (&["h3"], "DoH3 ALPN must be [\"h3\"]"),
    };
    let alpn = settings.take_exact("alpn")
        .unwrap_or_else(|| Value::Array(offered.iter().copied().map(Value::from).collect()));
    let valid = alpn.as_array().is_some_and(|tokens| {
        (protocol == DnsServerTlsProtocol::Dot || !tokens.is_empty())
            && tokens.len() <= offered.len()
            && tokens.iter().all(|token| token.as_str().is_some_and(|token| offered.contains(&token)))
    });
    if !valid {
        return Err(invalid(settings.field_path("alpn"), message));
    }
    let carrier = if matches!(protocol, DnsServerTlsProtocol::Doq | DnsServerTlsProtocol::Doh3) { StreamNetwork::Quic } else { StreamNetwork::Tcp };
    let min_explicit = settings.get_exact("minVersion").is_some();
    let min_explicit_12 = settings
        .get_exact("minVersion")
        .and_then(Value::as_str)
        == Some("1.2");
    let mut options = tls_options(&mut settings, carrier, None)?;
    let server_extras = parse_server_tls_common_extras(
        &mut settings,
        &mut options.versions,
        min_explicit,
        carrier == StreamNetwork::Quic,
        certificates.directory(),
        warnings,
    )?;
    if min_explicit_12
        && server_extras
            .key_exchange_groups
            .as_deref()
            .is_some_and(|g| !g.is_empty() && g.iter().all(|k| k.is_pq()))
    {
        return Err(invalid(
            settings.field_path("keyExchangeGroups"),
            "PQ-only keyExchangeGroups cannot be paired with explicit minVersion \"1.2\"",
        ));
    }
    let client_auth = super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
    let (entries, inplace_acme_tags) = server_entries(&mut settings, certificates)?;
    let path = settings.path().to_owned();
    settings.finish()?;
    let alpn_path = format!("{path}.alpn");
    let effective_acme = if carrier == StreamNetwork::Tcp {
        inplace_acme_tags
    } else {
        Box::new([])
    };
    let plan = crate::TlsPlan::native_server_entries(
        crate::tls::parse_raw_alpn_value(Some(alpn), &alpn_path)?,
        entries,
        effective_acme,
    )
    .with_raw_options(options)
    .with_client_auth(client_auth);
    let plan = server_extras.apply_to(plan);
    Ok((plan.raw_server().cloned(), handshake_timeout))
}

pub(super) type HysteriaRealmSecurityPlan = (
    Option<RawTlsServerPlan>,
    Option<crate::StreamPlan>,
    Option<u64>,
);

pub(super) fn parse_hysteria_realm_security(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<HysteriaRealmSecurityPlan, ConfigError> {
    let Some(mut security) = take_object(object, "security")? else {
        return Ok((None, None, None));
    };
    let hs_path = security.field_path("handshakeTimeoutSecs");
    let handshake_timeout_secs =
        super::connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let type_path = security.field_path("type");
    let kind = take_effective_security_type(&mut security, false)?;
    let settings_path = security.field_path("settings");
    let settings = take_object(&mut security, "settings")?;
    security.finish()?;
    match kind.as_str() {
        "none" => {
            forbid_none_security_extras(
                handshake_timeout_secs.is_some(),
                &hs_path,
                settings.as_ref(),
            )?;
            Ok((None, None, None))
        }
        "tls" => {
            let mut settings = settings.unwrap_or_else(|| empty_object(settings_path));
            let offered: &[&str] = &["h2", "http/1.1"];
            let alpn_path = settings.field_path("alpn");
            let alpn = settings
                .take_exact("alpn")
                .unwrap_or_else(|| Value::Array(offered.iter().copied().map(Value::from).collect()));
            let mut seen_alpn = HashSet::new();
            let valid = alpn.as_array().is_some_and(|tokens| {
                !tokens.is_empty()
                    && tokens.len() <= offered.len()
                    && tokens.iter().all(|token| {
                        token
                            .as_str()
                            .is_some_and(|s| offered.contains(&s) && seen_alpn.insert(s.to_owned()))
                    })
            });
            if !valid {
                return Err(invalid(
                    alpn_path,
                    "hysteriaRealm TLS ALPN requires unique tokens from [\"h2\", \"http/1.1\"]",
                ));
            }
            let min_explicit = settings.get_exact("minVersion").is_some();
            let mut options = tls_options(&mut settings, StreamNetwork::Tcp, None)?;
            let server_extras = parse_server_tls_common_extras(
                &mut settings,
                &mut options.versions,
                min_explicit,
                false,
                certificates.directory(),
                warnings,
            )?;
            let client_auth =
                super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
            let (entries, inplace_acme_tags) = server_entries(&mut settings, certificates)?;
            settings.finish()?;
            let tls_plan = crate::TlsPlan::native_server_entries(
                crate::tls::parse_raw_alpn_value(Some(alpn), &alpn_path)?,
                entries,
                inplace_acme_tags,
            )
            .with_raw_options(options)
            .with_client_auth(client_auth);
            let tls_plan = server_extras.apply_to(tls_plan);
            let raw = tls_plan
                .raw_server()
                .cloned()
                .ok_or_else(|| invalid(type_path, "hysteriaRealm TLS requires server certificates"))?;
            let mut stream = crate::StreamPlan::native(
                crate::stream::NativeTransport::Tcp(None),
                StreamSecurityPlan::Tls(tls_plan),
            );
            if let Some(secs) = handshake_timeout_secs {
                stream = stream.with_handshake_timeout_secs(Some(secs));
            }
            Ok((Some(raw), Some(stream), handshake_timeout_secs))
        }
        "reality" => Err(invalid(
            type_path,
            "hysteriaRealm inbound supports only security.type \"none\" or \"tls\"",
        )),
        _ => Err(invalid(
            type_path,
            "hysteriaRealm inbound security.type must be \"none\" or \"tls\"",
        )),
    }
}

#[derive(Clone, Copy)]
pub(super) struct StreamSecurityContext {
    pub(super) network: StreamNetwork,
    pub(super) xhttp_version: Option<VersionSelection>,
    pub(super) legacy_http_versions: Option<crate::LegacyHttpVersions>,
    pub(super) default_tcp_client_alpn: bool,
    pub(super) default_fingerprint: Option<BrowserFingerprint>,
    pub(super) has_detour: bool,
}

pub(super) fn parse_with_default_tcp_client_alpn_and_fingerprint(
    object: &mut JsonObject,
    role: Role<'_>,
    ctx: StreamSecurityContext,
    certificates: &mut Certificates<'_>,
    dns: Option<&mut DnsReferences>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(StreamSecurityPlan, Option<u64>), ConfigError> {
    let StreamSecurityContext {
        network,
        xhttp_version,
        legacy_http_versions,
        default_fingerprint,
        has_detour,
        ..
    } = ctx;
    let Some(mut security) = take_object(object, "security")? else {
        return Ok((StreamSecurityPlan::None, None));
    };
    let hs_path = security.field_path("handshakeTimeoutSecs");
    let handshake_timeout_secs =
        super::connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let sec_type_path = security.field_path("type");
    let kind = take_effective_security_type(&mut security, false)?;
    let settings_path = security.field_path("settings");
    let settings_opt = take_object(&mut security, "settings")?;
    security.finish()?;
    if kind == "none" {
        forbid_none_security_extras(
            handshake_timeout_secs.is_some(),
            &hs_path,
            settings_opt.as_ref(),
        )?;
        return Ok((StreamSecurityPlan::None, None));
    }
    let settings = settings_opt.unwrap_or_else(|| empty_object(settings_path));
    let plan = match kind.as_str() {
        "tls" => StreamSecurityPlan::Tls(tls(settings, role, ctx, certificates, dns, warnings)?),
        "reality"
            if matches!(network, StreamNetwork::Mkcp | StreamNetwork::Quic)
                || (network == StreamNetwork::Http1 && legacy_http_versions.is_none())
                || xhttp_version.is_some_and(|versions| {
                    match versions.versions {
                        XhttpVersions::Single(XhttpHttpVersion::H2) | XhttpVersions::H1AndH2 => false,
                        XhttpVersions::Single(XhttpHttpVersion::H1) => versions.auto,
                        _ => true,
                    }
                }) =>
        {
            return Err(invalid(
                sec_type_path,
                "REALITY is not supported for this transport by this build",
            ));
        }
        "reality" => {
            StreamSecurityPlan::Reality(reality_with_default(
                settings,
                role,
                default_fingerprint,
                certificates.directory(),
                certificates.tun_platform(),
                has_detour,
                warnings,
            )?)
        }
        _ => {
            return Err(invalid(
                sec_type_path,
                "expected security none, tls or reality",
            ));
        }
    };
    Ok((plan, handshake_timeout_secs))
}

#[allow(
    clippy::too_many_lines,
    reason = "compiles server and client TLS plans across all transports, ALPN profiles, overrides, and ECH"
)]
fn tls(
    mut settings: JsonObject,
    role: Role<'_>,
    ctx: StreamSecurityContext,
    certificates: &mut Certificates<'_>,
    dns: Option<&mut DnsReferences>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::TlsPlan, ConfigError> {
    let StreamSecurityContext {
        network,
        xhttp_version,
        legacy_http_versions,
        default_tcp_client_alpn,
        default_fingerprint,
        has_detour,
    } = ctx;
    let path = settings.path().to_owned();
    let fingerprint_path = settings.field_path("fingerprint");
    let explicit_alpn_provided = settings.get_exact("alpn").is_some();
    let mut fields = Map::new();
    let no_alpn = prepare_alpn(
        &mut settings,
        &mut fields,
        role,
        network,
        xhttp_version,
        legacy_http_versions,
        default_tcp_client_alpn,
    )?;
    let xhttp_version_sel = xhttp_version.map(|selection| selection.versions);
    let quic_carrier = network == StreamNetwork::Quic
        || xhttp_version_sel.is_some_and(|versions| versions.includes(XhttpHttpVersion::H3));
    let mut overrides = if matches!(role, Role::Client(..)) {
        Some(parse_client_hello_overrides(&mut settings)?)
    } else {
        None
    };
    let min_explicit = settings.get_exact("minVersion").is_some();
    let min_explicit_12 = settings
        .get_exact("minVersion")
        .and_then(Value::as_str)
        == Some("1.2");
    let mut options = tls_options(&mut settings, network, xhttp_version_sel)?;
    if let Some(ov) = overrides.as_mut() {
        if min_explicit_12
            && ov
                .key_exchange_groups
                .as_deref()
                .is_some_and(|g| !g.is_empty() && g.iter().all(|k| k.is_pq()))
        {
            return Err(invalid(
                &ov.groups_path,
                "PQ-only keyExchangeGroups cannot be paired with explicit minVersion \"1.2\"",
            ));
        }
        validate_and_finalize_client_hello_overrides(
            &mut options.versions,
            min_explicit,
            ov,
            warnings,
        )?;
    }
    let is_pure_udp_or_unix = matches!(role, Role::Client(endpoint) if endpoint.is_unix())
        || matches!(network, StreamNetwork::Quic | StreamNetwork::Mkcp)
        || xhttp_version_sel == Some(XhttpVersions::Single(XhttpHttpVersion::H3));
    let mut client_ktls = KtlsPlan::default();
    let mut client_key_log_file = None;
    let mut server_extras = None;
    let mut fingerprint_inherited = false;
    let (server_certs, client_auth, live_client, ech_obj) = match role {
        Role::Server => {
            let extras = parse_server_tls_common_extras(
                &mut settings,
                &mut options.versions,
                min_explicit,
                is_pure_udp_or_unix,
                certificates.directory(),
                warnings,
            )?;
            if min_explicit_12
                && extras
                    .key_exchange_groups
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && g.iter().all(|k| k.is_pq()))
            {
                return Err(invalid(
                    settings.field_path("keyExchangeGroups"),
                    "PQ-only keyExchangeGroups cannot be paired with explicit minVersion \"1.2\"",
                ));
            }
            server_extras = Some(extras);
            let client_auth =
                super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
            let pair = server_entries(&mut settings, certificates)?;
            (Some(pair), client_auth, None, None)
        }
        Role::Client(endpoint) => {
            if endpoint.is_unix()
                && settings.get_exact("serverName").is_none()
                && settings.get_exact("verifyServerNames").is_none()
                && settings.get_exact("insecure").and_then(Value::as_bool) != Some(true)
                && !json_trust_has_nameless_anchor(settings.get_exact("trust"))
            {
                return Err(invalid(
                    settings.field_path("serverName"),
                    "Unix outbound TLS requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
                ));
            }
            let ech_obj = take_object(&mut settings, "ech")?;
            // Stream TLS inherits any default fingerprint; QUIC/H3 outbounds inherit
            // only Chrome ("chrome" -> Chrome QUIC Parrot) and auto-skip TCP-only defaults.
            let inherited_fp = if quic_carrier {
                default_fingerprint.filter(|fp| *fp == BrowserFingerprint::Chrome133)
            } else {
                default_fingerprint
            };
            fingerprint_inherited =
                settings.get_exact("fingerprint").is_none() && inherited_fp.is_some();
            let default_addr = endpoint.network().map(|(server, _)| server.as_text());
            let ver = parse_client_verification_fields(
                &mut settings,
                certificates,
                &ClientVerificationOptions {
                    directory_override: None,
                    default_server_name: default_addr.as_deref(),
                    fallback_verify_address: default_addr.as_deref(),
                    allow_disable_sni: true,
                    insecure_warning_message: Some(
                        "high severity: outbound TLS disables certificate verification",
                    ),
                },
                warnings,
            )?;
            let fp = take_native_fingerprint(&mut settings, inherited_fp)?;
            client_ktls = parse_ktls(&mut settings, has_detour, is_pure_udp_or_unix, warnings)?;
            client_key_log_file =
                parse_key_log_file(&mut settings, certificates.directory(), warnings)?;
            (None, None, Some((ver, fp)), ech_obj)
        }
    };
    settings.finish()?;
    let alpn_path = format!("{path}.alpn");
    let mut plan = if let Some((entries, inplace_acme_tags)) = server_certs {
        server_alpn(&mut fields, &path, network, legacy_http_versions, no_alpn)?;
        let tcp_acme = if matches!(network, StreamNetwork::Mkcp | StreamNetwork::Quic)
            || xhttp_version_sel.is_some_and(|v| v == XhttpVersions::Single(XhttpHttpVersion::H3))
        {
            Box::new([])
        } else {
            inplace_acme_tags
        };
        crate::TlsPlan::native_server_entries(
            crate::tls::parse_raw_alpn_value(fields.remove("alpn"), &alpn_path)?,
            entries,
            tcp_acme,
        )
        .with_client_auth(client_auth)
    } else {
        let (ver, fp) = live_client
            .ok_or_else(|| invalid(&path, "missing parsed client TLS verification fields"))?;
        let raw_alpn = fields.remove("alpn").unwrap_or_else(|| Value::Array(Vec::new()));
        let mut alpn = parse_native_alpn_value(raw_alpn, &alpn_path)?;
        if xhttp_version.is_none() {
            if let Some(versions) = legacy_http_versions {
                match versions {
                    crate::LegacyHttpVersions::H1Only => {
                        if !explicit_alpn_provided {
                            alpn = Box::new(["http/1.1".into()]);
                        } else if !alpn.is_empty() && !alpn.iter().any(|t| t.as_ref() == "http/1.1")
                        {
                            return Err(invalid(
                                &alpn_path,
                                "HTTP/1.1 TLS client ALPN must include \"http/1.1\" or be []",
                            ));
                        }
                    }
                    crate::LegacyHttpVersions::H2Only => {
                        if !explicit_alpn_provided {
                            alpn = Box::new(["h2".into(), "http/1.1".into()]);
                        } else if alpn.is_empty() || !alpn.iter().any(|t| t.as_ref() == "h2") {
                            return Err(invalid(
                                &alpn_path,
                                "HTTP/2 TLS client ALPN must include \"h2\"",
                            ));
                        }
                    }
                    crate::LegacyHttpVersions::H1AndH2 => {
                        if !explicit_alpn_provided {
                            alpn = Box::new(["h2".into(), "http/1.1".into()]);
                        } else if !alpn.is_empty()
                            && !alpn.iter().any(|t| matches!(t.as_ref(), "h2" | "http/1.1"))
                        {
                            return Err(invalid(
                                &alpn_path,
                                "HTTP TLS client ALPN must include \"h2\" or \"http/1.1\" or be []",
                            ));
                        }
                    }
                }
            } else {
                match network {
                    StreamNetwork::Quic => {
                        if alpn.is_empty() {
                            alpn = Box::new(["h3".into()]);
                        }
                    }
                    StreamNetwork::Ws | StreamNetwork::HttpUpgrade => {
                        if !explicit_alpn_provided {
                            alpn = Box::new(["http/1.1".into()]);
                        } else if !alpn.is_empty() && !alpn.iter().any(|t| t.as_ref() == "http/1.1")
                        {
                            let msg = if network == StreamNetwork::Ws {
                                "WebSocket TLS client ALPN must include \"http/1.1\" or be []"
                            } else {
                                "HTTPUpgrade TLS client ALPN must include \"http/1.1\" or be []"
                            };
                            return Err(invalid(&alpn_path, msg));
                        }
                    }
                    StreamNetwork::Grpc => {
                        if !explicit_alpn_provided {
                            alpn = Box::new(["h2".into(), "http/1.1".into()]);
                        } else if alpn.is_empty() || !alpn.iter().any(|t| t.as_ref() == "h2") {
                            return Err(invalid(
                                &alpn_path,
                                "gRPC TLS ALPN must include \"h2\"",
                            ));
                        }
                    }
                    StreamNetwork::H2 => {
                        if alpn.is_empty() {
                            alpn = Box::new(["h2".into()]);
                        } else if !matches!(alpn.as_ref(), [one] if one.as_ref() == "h2") {
                            return Err(invalid(
                                &alpn_path,
                                "legacy HTTP/2 TLS ALPN must be exactly h2",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        warn_browser_alpn_deviation(fp, explicit_alpn_provided, &alpn, &alpn_path, warnings);
        crate::TlsPlan::native_client(ver.server_name.unwrap_or_default(), alpn, fp)
            .with_live_client_options(ver.trust_auto_reload, ver.client_cert)
            .with_client_verification(
                ver.insecure,
                ver.disable_sni,
                ver.verify_server_names,
                ver.trust,
            )
    }
    .with_raw_options(options);
    if let Some(extras) = server_extras {
        plan = extras.apply_to(plan);
    } else {
        plan = plan
            .with_client_ktls(client_ktls)
            .with_client_key_log_file(client_key_log_file);
    }
    if let Some(ov) = overrides.as_ref() {
        plan = plan.with_client_hello_overrides(
            ov.disable_pq_key_exchange,
            ov.key_exchange_groups.clone(),
            ov.tls12_cipher_suites.clone(),
        );
        if let Some(fp) = plan.fingerprint() {
            validate_and_warn_fingerprint_override(
                fp,
                options.versions,
                ov,
                &fingerprint_path,
                warnings,
            )?;
        }
    }
    if quic_carrier
        && plan
            .fingerprint()
            .is_some_and(|fp| fp != BrowserFingerprint::Chrome133)
    {
        return Err(invalid(
            fingerprint_path,
            "QUIC/H3 only supports \"rustls\" or Chrome QUIC Parrot (\"chrome\")",
        ));
    }
    let ech_disable_sni = plan
        .raw_client()
        .is_some_and(crate::RawTlsClientPlan::disable_sni);
    let ech = ech_obj
        .map(|obj| {
            parse_client_ech(
                obj,
                ClientEchContext {
                    directory: certificates.directory(),
                    effective_sni: plan.server_name(),
                    fingerprint: plan.fingerprint(),
                    dns,
                    flags: ClientEchFlags::empty()
                        .with(ClientEchFlags::QUIC_CARRIER, quic_carrier)
                        .with(
                            ClientEchFlags::SUPPORTS_TLS13_MAX,
                            options.versions != TlsVersions::Tls12,
                        )
                        .with(
                            ClientEchFlags::FINGERPRINT_INHERITED,
                            fingerprint_inherited,
                        )
                        .with(ClientEchFlags::HAS_DETOUR, has_detour)
                        .with(ClientEchFlags::DISABLE_SNI, ech_disable_sni),
                },
                warnings,
            )
        })
        .transpose()?
        .flatten();
    plan = plan.with_client_ech(ech);
    #[cfg(feature = "experimental-h3")]
    if xhttp_version_sel.is_some_and(|versions| versions.includes(XhttpHttpVersion::H3)) {
        return Ok(plan.with_h3_capability());
    }
    Ok(plan)
}

pub(super) type ServerCertEntries = (Box<[ServerCertEntryPlan]>, Box<[Box<str>]>);

pub(super) fn server_entries(
    settings: &mut JsonObject,
    certificates: &mut Certificates<'_>,
) -> Result<ServerCertEntries, ConfigError> {
    let path = settings.field_path("certificates");
    let raw_entries = nonempty_array(required(settings, "certificates")?, &path)?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut seen_providers = HashSet::new();
    let mut inplace_acme_tags = Vec::new();
    for (index, value) in raw_entries.into_iter().enumerate() {
        let cert_obj = JsonObject::from_value(value, format!("{path}[{index}]"))?;
        let provider_path = cert_obj.field_path("provider");
        let (entry, acme_tag) = certificates.server_entry(cert_obj)?;
        if let ServerCertEntryPlan::ProviderRef { ref tag } = entry
            && !seen_providers.insert(tag.clone())
        {
            return Err(invalid(
                &provider_path,
                "duplicate certificate provider reference in TLS certificates",
            ));
        }
        if let Some(acme_tag) = acme_tag {
            inplace_acme_tags.push(acme_tag);
        }
        entries.push(entry);
    }
    Ok((
        entries.into_boxed_slice(),
        inplace_acme_tags.into_boxed_slice(),
    ))
}

fn parse_native_alpn_value(
    value: Value,
    path: &str,
) -> Result<Box<[Box<str>]>, ConfigError> {
    let mut seen = HashSet::new();
    let list = match value {
        Value::Array(items) if items.len() <= 16 => items,
        Value::Array(_) => {
            return Err(invalid(path, "ALPN list cannot contain more than 16 tokens"));
        }
        _ => return Err(wrong_type(path, "array")),
    };
    let mut out = Vec::with_capacity(list.len());
    for (idx, item) in list.into_iter().enumerate() {
        let ep = format!("{path}[{idx}]");
        let token = string(item, &ep)?;
        if token.is_empty()
            || token.len() > 255
            || token.bytes().any(|b| b <= b' ' || b == 0x7f)
            || !seen.insert(token.clone())
        {
            return Err(invalid(ep, "invalid or duplicate ALPN protocol token"));
        }
        out.push(token.into_boxed_str());
    }
    Ok(out.into_boxed_slice())
}

pub(super) fn warn_browser_alpn_deviation(
    fp: Option<BrowserFingerprint>,
    explicit_alpn: bool,
    alpn: &[Box<str>],
    alpn_path: &str,
    warnings: &mut Vec<ConfigWarning>,
) {
    let Some(fp) = fp else {
        return;
    };
    if !explicit_alpn
        || !matches!(
            fp,
            BrowserFingerprint::Chrome133
                | BrowserFingerprint::Firefox148
                | BrowserFingerprint::Safari26_3
        )
    {
        return;
    }
    let is_deviating =
        alpn.is_empty() || matches!(alpn, [one] if one.as_ref() == "h2");
    if is_deviating {
        warnings.push(ConfigWarning {
            path: alpn_path.to_owned(),
            message: "explicit ALPN [] or [\"h2\"] deviates from authentic browser ALPN offer characteristics".into(),
        });
    }
}

fn take_native_fingerprint(
    settings: &mut JsonObject,
    default_fingerprint: Option<BrowserFingerprint>,
) -> Result<Option<BrowserFingerprint>, ConfigError> {
    let fp_path = settings.field_path("fingerprint");
    match optional_string(settings, "fingerprint")? {
        Some(value) => parse_native_browser_fingerprint(&value, fp_path),
        None => Ok(default_fingerprint),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DnsTlsProtocol {
    Dot,
    Https,
    Quic,
    Http3,
}

#[allow(
    clippy::too_many_lines,
    reason = "parses DNS-over-TLS/HTTPS/QUIC/H3 client TLS configuration and protocol-specific ALPN rules"
)]
pub(super) fn dns_tls(
    mut settings: JsonObject,
    server: &AddressPlan,
    is_unix: bool,
    certificates: &mut Certificates<'_>,
    protocol: DnsTlsProtocol,
    has_detour: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::RawTlsClientPlan, ConfigError> {
    let alpn_path = settings.field_path("alpn");
    let fingerprint_path = settings.field_path("fingerprint");
    let over_quic = matches!(protocol, DnsTlsProtocol::Quic | DnsTlsProtocol::Http3);
    let network = if over_quic {
        StreamNetwork::Quic
    } else {
        StreamNetwork::Tcp
    };
    let mut overrides = parse_client_hello_overrides(&mut settings)?;
    let min_explicit = settings.get_exact("minVersion").is_some();
    let min_explicit_12 = settings
        .get_exact("minVersion")
        .and_then(Value::as_str)
        == Some("1.2");
    let mut options = tls_options(&mut settings, network, None)?;
    if min_explicit_12
        && overrides
            .key_exchange_groups
            .as_deref()
            .is_some_and(|g| !g.is_empty() && g.iter().all(|k| k.is_pq()))
    {
        return Err(invalid(
            &overrides.groups_path,
            "PQ-only keyExchangeGroups cannot be paired with explicit minVersion \"1.2\"",
        ));
    }
    validate_and_finalize_client_hello_overrides(
        &mut options.versions,
        min_explicit,
        &mut overrides,
        warnings,
    )?;
    let alpn = settings.take_exact("alpn");
    let explicit_alpn_provided = alpn.is_some();
    let alpn_val = if protocol == DnsTlsProtocol::Https {
        let offered = alpn.unwrap_or_else(|| Value::Array(vec!["h2".into(), "http/1.1".into()]));
        let valid = offered.as_array().is_some_and(|protocols| {
            matches!(protocols.as_slice(), [one] if one == "h2" || one == "http/1.1")
                || matches!(protocols.as_slice(), [first, second] if
                    (first == "h2" && second == "http/1.1") || (first == "http/1.1" && second == "h2"))
        });
        if !valid {
            return Err(invalid(
                &alpn_path,
                "DNS over HTTPS accepts a nonempty unique list of h2 and http/1.1",
            ));
        }
        offered
    } else if protocol != DnsTlsProtocol::Dot {
        let (token, diagnostic) = match protocol {
            DnsTlsProtocol::Quic => ("doq", "DNS over QUIC requires ALPN [\"doq\"]"),
            DnsTlsProtocol::Http3 => ("h3", "DNS over HTTP/3 requires ALPN [\"h3\"]"),
            DnsTlsProtocol::Https => unreachable!("DoH ALPN validated above"),
            DnsTlsProtocol::Dot => unreachable!("DoT permits multiple ALPN configurations"),
        };
        let required = Value::Array(vec![Value::from(token)]);
        if alpn
            .as_ref()
            .is_some_and(|specified| specified != &required)
        {
            return Err(invalid(&alpn_path, diagnostic));
        }
        required
    } else if let Some(alpn) = alpn {
        if alpn.as_array().is_none_or(|protocols| {
            !protocols.is_empty() && protocols.as_slice() != [Value::from("dot")]
        }) {
            return Err(invalid(
                &alpn_path,
                "DNS over TLS accepts dot or an empty ALPN list",
            ));
        }
        alpn
    } else {
        Value::Array(Vec::new())
    };
    let alpn_tokens = parse_native_alpn_value(alpn_val, &alpn_path)?;
    let ech_obj = take_object(&mut settings, "ech")?;
    let default_addr = (!is_unix).then(|| server.as_text());
    let ver = parse_client_verification_fields(
        &mut settings,
        certificates,
        &ClientVerificationOptions {
            directory_override: None,
            default_server_name: default_addr.as_deref(),
            fallback_verify_address: default_addr.as_deref(),
            allow_disable_sni: true,
            insecure_warning_message: Some(
                "high severity: DNS resolver disables TLS certificate verification",
            ),
        },
        warnings,
    )?;
    let fp = take_native_fingerprint(&mut settings, None)?;
    let ktls = parse_ktls(&mut settings, has_detour, over_quic || is_unix, warnings)?;
    let key_log_file = parse_key_log_file(&mut settings, certificates.directory(), warnings)?;
    settings.finish()?;
    warn_browser_alpn_deviation(fp, explicit_alpn_provided, &alpn_tokens, &alpn_path, warnings);
    let mut plan =
        crate::TlsPlan::native_client(ver.server_name.unwrap_or_default(), alpn_tokens, fp)
            .with_raw_options(options)
            .with_live_client_options(ver.trust_auto_reload, ver.client_cert)
            .with_client_verification(
                ver.insecure,
                ver.disable_sni,
                ver.verify_server_names,
                ver.trust,
            )
            .with_client_hello_overrides(
                overrides.disable_pq_key_exchange,
                overrides.key_exchange_groups.clone(),
                overrides.tls12_cipher_suites.clone(),
            )
            .with_client_ktls(ktls)
            .with_client_key_log_file(key_log_file);
    if over_quic
        && plan
            .fingerprint()
            .is_some_and(|fp| fp != BrowserFingerprint::Chrome133)
    {
        return Err(invalid(
            fingerprint_path,
            "DNS over QUIC/H3 only supports \"rustls\" or Chrome QUIC Parrot (\"chrome\")",
        ));
    }
    if let Some(fp) = plan.fingerprint() {
        validate_and_warn_fingerprint_override(
            fp,
            options.versions,
            &overrides,
            &fingerprint_path,
            warnings,
        )?;
    }
    let ech = ech_obj
        .map(|obj| {
            parse_client_ech(
                obj,
                ClientEchContext {
                    directory: certificates.directory(),
                    effective_sni: plan.server_name(),
                    fingerprint: plan.fingerprint(),
                    dns: None,
                    flags: ClientEchFlags::empty()
                        .with(ClientEchFlags::QUIC_CARRIER, over_quic)
                        .with(
                            ClientEchFlags::SUPPORTS_TLS13_MAX,
                            options.versions != TlsVersions::Tls12,
                        )
                        .with(ClientEchFlags::HAS_DETOUR, has_detour)
                        .with(ClientEchFlags::DISABLE_SNI, ver.disable_sni),
                },
                warnings,
            )
        })
        .transpose()?
        .flatten();
    plan = plan.with_client_ech(ech);
    plan.raw_client()
        .cloned()
        .ok_or_else(|| invalid(&alpn_path, "compiled DNS TLS plan is not a client plan"))
}

#[allow(
    clippy::too_many_lines,
    reason = "validates transport-specific and version-specific ALPN offers across TCP, QUIC, and XHTTP"
)]
fn prepare_alpn(
    settings: &mut JsonObject,
    fields: &mut Map<String, Value>,
    role: Role<'_>,
    network: StreamNetwork,
    xhttp_version: Option<VersionSelection>,
    legacy_http_versions: Option<crate::LegacyHttpVersions>,
    default_tcp_client_alpn: bool,
) -> Result<bool, ConfigError> {
    let provided = settings.take_exact("alpn");
    let no_alpn = provided
        .as_ref()
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if xhttp_version.is_some_and(|selection| selection.auto) {
        let offered =
            provided.unwrap_or_else(|| Value::Array(vec!["h2".into(), "http/1.1".into()]));
        let path = settings.field_path("alpn");
        let Some(protocols) = offered.as_array() else {
            return Err(invalid(&path, "ALPN must be an array of protocol IDs"));
        };
        if protocols.iter().any(|token| token.as_str() == Some("h3")) {
            return Err(invalid(&path, "XHTTP auto is TCP-only; set httpVersion to \"h3\" for HTTP/3"));
        }
        let mut seen = HashSet::new();
        if !protocols.iter().all(|token| {
            token.as_str().is_some_and(|id| matches!(id, "h2" | "http/1.1") && seen.insert(id))
        }) {
            return Err(invalid(&path, "XHTTP auto ALPN must contain only unique \"h2\" or \"http/1.1\" tokens"));
        }
        fields.insert("alpn".to_owned(), offered);
        return Ok(no_alpn);
    }
    let xhttp_version = xhttp_version.map(|selection| selection.versions);
    if let (Role::Server, Some(versions)) = (role, xhttp_version) {
        let path = settings.field_path("alpn");
        let (offered, empty) = inbound_xhttp_alpn(versions, provided, &path)?;
        fields.insert("alpn".to_owned(), offered);
        return Ok(empty);
    }
    let fixed_h1 = xhttp_version == Some(XhttpVersions::Single(XhttpHttpVersion::H1));
    if provided.as_ref().is_some_and(Value::is_null)
        || (no_alpn
            && legacy_http_versions.is_none()
            && (matches!(
                network,
                StreamNetwork::Grpc | StreamNetwork::H2 | StreamNetwork::Quic
            ) || (network == StreamNetwork::Xhttp && !fixed_h1)))
        || (no_alpn
            && matches!(
                (legacy_http_versions, role),
                (Some(crate::LegacyHttpVersions::H2Only), _)
                    | (Some(crate::LegacyHttpVersions::H1AndH2), Role::Server)
            ))
    {
        return Err(invalid(
            settings.field_path("alpn"),
            "ALPN must declare a supported protocol for this transport",
        ));
    }
    let Some(versions) = xhttp_version else {
        if let Some(alpn) = provided {
            fields.insert("alpn".to_owned(), alpn);
        } else if default_tcp_client_alpn
            && matches!(role, Role::Client(..))
            && matches!(network, StreamNetwork::Tcp | StreamNetwork::Mkcp)
        {
            fields.insert(
                "alpn".to_owned(),
                Value::Array(vec!["h2".into(), "http/1.1".into()]),
            );
        }
        return Ok(no_alpn);
    };
    let XhttpVersions::Single(version) = versions else {
        return Err(invalid(
            settings.field_path("alpn"),
            "explicit outbound XHTTP requires one HTTP version",
        ));
    };
    let protocol = match version {
        XhttpHttpVersion::H1 => "http/1.1",
        XhttpHttpVersion::H2 => "h2",
        XhttpHttpVersion::H3 => "h3",
    };
    let default = if version == XhttpHttpVersion::H2 && matches!(role, Role::Client(..)) {
        Value::Array(vec!["h2".into(), "http/1.1".into()])
    } else {
        Value::Array(vec![protocol.into()])
    };
    let offered = provided.unwrap_or_else(|| default.clone());
    let compatible_client_offer = version != XhttpHttpVersion::H3
        && matches!(role, Role::Client(..))
        && offered
            .as_array()
            .is_some_and(|values| values.contains(&Value::from(protocol)));
    if offered != default && !(fixed_h1 && no_alpn) && !compatible_client_offer {
        return Err(invalid(
            settings.field_path("alpn"),
            "ALPN does not match the selected XHTTP version",
        ));
    }
    fields.insert("alpn".to_owned(), offered);
    Ok(no_alpn)
}

fn inbound_xhttp_alpn(
    versions: XhttpVersions,
    provided: Option<Value>,
    path: &str,
) -> Result<(Value, bool), ConfigError> {
    let enabled = [
        (XhttpHttpVersion::H2, "h2"),
        (XhttpHttpVersion::H1, "http/1.1"),
        (XhttpHttpVersion::H3, "h3"),
    ]
    .into_iter()
    .filter_map(|(version, token)| versions.includes(version).then_some(Value::from(token)))
    .collect::<Vec<_>>();
    let Some(offered) = provided else {
        return Ok((Value::Array(enabled), false));
    };
    let Some(protocols) = offered.as_array() else {
        return Err(invalid(path, "ALPN must be an array of protocol IDs"));
    };
    if protocols.is_empty() && versions == XhttpVersions::Single(XhttpHttpVersion::H1) {
        return Ok((offered, true));
    }
    // Exact cardinality and membership preserve priority without duplicates.
    if protocols.len() != enabled.len() || !enabled.iter().all(|token| protocols.contains(token)) {
        return Err(invalid(
            path,
            "XHTTP ALPN must contain each enabled protocol exactly once; change httpVersions to change which versions are enabled",
        ));
    }
    Ok((offered, false))
}

pub(super) fn tls_options(
    settings: &mut JsonObject,
    network: StreamNetwork,
    xhttp_version: Option<XhttpVersions>,
) -> Result<RawTlsOptions, ConfigError> {
    let min = optional_string(settings, "minVersion")?;
    let max = optional_string(settings, "maxVersion")?;
    let session_tickets = optional_bool(settings, "sessionTickets")?;
    if xhttp_version.is_some_and(|versions| versions.includes(XhttpHttpVersion::H3))
        && max.as_deref() == Some("1.2")
    {
        return Err(invalid(
            settings.field_path("maxVersion"),
            "QUIC requires TLS 1.3",
        ));
    }
    if network == StreamNetwork::Quic
        || xhttp_version == Some(XhttpVersions::Single(XhttpHttpVersion::H3))
    {
        if min.as_deref().is_some_and(|v| !matches!(v, "1.2" | "1.3")) {
            return Err(invalid(
                settings.field_path("minVersion"),
                "supported TLS versions are 1.2 and 1.3",
            ));
        }
        match max.as_deref() {
            None | Some("1.3") => {}
            Some("1.2") => {
                return Err(invalid(
                    settings.field_path("maxVersion"),
                    "QUIC requires TLS maxVersion >= \"1.3\"",
                ));
            }
            Some(_) => {
                return Err(invalid(
                    settings.field_path("maxVersion"),
                    "invalid TLS maximum version",
                ));
            }
        }
        return Ok(RawTlsOptions {
            versions: TlsVersions::Tls13,
            session_tickets: session_tickets.unwrap_or(true),
        });
    }
    let min = min.as_deref().unwrap_or("1.2");
    let max = max.as_deref().unwrap_or("1.3");
    let versions = match (min, max) {
        ("1.2", "1.2") => TlsVersions::Tls12,
        ("1.3", "1.3") => TlsVersions::Tls13,
        ("1.2", "1.3") => TlsVersions::Tls12And13,
        (_, _) if !matches!(min, "1.2" | "1.3") => {
            return Err(invalid(
                settings.field_path("minVersion"),
                "supported TLS versions are 1.2 and 1.3",
            ));
        }
        _ => {
            return Err(invalid(
                settings.field_path("maxVersion"),
                "invalid TLS maximum version",
            ));
        }
    };
    Ok(RawTlsOptions {
        versions,
        session_tickets: session_tickets.unwrap_or(true),
    })
}

fn server_alpn(
    fields: &mut Map<String, Value>,
    path: &str,
    network: StreamNetwork,
    legacy_http_versions: Option<crate::LegacyHttpVersions>,
    no_alpn: bool,
) -> Result<(), ConfigError> {
    let alpn_path = format!("{path}.alpn");
    if let Some(versions) = legacy_http_versions {
        match versions {
            crate::LegacyHttpVersions::H1Only => {
                if !no_alpn {
                    let allowed = Value::Array(vec![Value::from("http/1.1")]);
                    if fields.get("alpn").is_some_and(|value| value != &allowed) {
                        return Err(invalid(
                            &alpn_path,
                            "ALPN does not match the selected transport",
                        ));
                    }
                    fields.insert("alpn".to_owned(), allowed);
                }
            }
            crate::LegacyHttpVersions::H2Only => {
                let allowed = Value::Array(vec![Value::from("h2")]);
                if fields.get("alpn").is_some_and(|value| value != &allowed) {
                    return Err(invalid(
                        &alpn_path,
                        "ALPN does not match the selected transport",
                    ));
                }
                fields.insert("alpn".to_owned(), allowed);
            }
            crate::LegacyHttpVersions::H1AndH2 => {
                if let Some(existing) = fields.remove("alpn") {
                    let parsed = parse_native_alpn_value(existing, &alpn_path)?;
                    if parsed.is_empty()
                        || !parsed
                            .iter()
                            .all(|t| matches!(t.as_ref(), "h2" | "http/1.1"))
                    {
                        return Err(invalid(
                            &alpn_path,
                            "mixed H1/H2 ALPN must be a non-empty unique subset of [\"h2\", \"http/1.1\"]",
                        ));
                    }
                    fields.insert(
                        "alpn".to_owned(),
                        Value::Array(parsed.iter().map(|t| Value::from(t.as_ref())).collect()),
                    );
                } else {
                    fields.insert(
                        "alpn".to_owned(),
                        Value::Array(vec![Value::from("h2"), Value::from("http/1.1")]),
                    );
                }
            }
        }
        return Ok(());
    }
    let expected = match network {
        StreamNetwork::Ws | StreamNetwork::HttpUpgrade if !no_alpn => Some("http/1.1"),
        StreamNetwork::Grpc | StreamNetwork::H2 => Some("h2"),
        _ => None,
    };
    if let Some(protocol) = expected {
        let allowed = Value::Array(vec![protocol.into()]);
        if fields.get("alpn").is_some_and(|value| value != &allowed) {
            return Err(invalid(
                &alpn_path,
                "ALPN does not match the selected transport",
            ));
        }
        fields.insert("alpn".to_owned(), allowed);
    } else if network == StreamNetwork::Quic && !fields.contains_key("alpn") {
        fields.insert(
            "alpn".to_owned(),
            Value::Array(vec![
                Value::from("h3"),
                Value::from("h2"),
                Value::from("http/1.1"),
            ]),
        );
    }
    Ok(())
}

