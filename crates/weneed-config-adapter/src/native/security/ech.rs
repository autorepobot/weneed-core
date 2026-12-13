// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native ECH server/client parsers, `ClientHello` crypto overrides, kTLS, and key-log helpers.

use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::super::certificates::material_path;
use super::super::dns::DnsReferences;
use super::super::rules::{array_entries, string};
use super::super::{invalid, optional_bool, optional_string, take_object, wrong_type};
use crate::json::JsonObject;
use crate::tls::{
    ClientEchOuterAlpn, ClientEchPlan, ClientEchSource, KtlsPlan, ServerEchPlan, ServerEchSource,
};
use crate::{
    BrowserFingerprint, ConfigError, ConfigWarning, StreamSecurityPlan, Tls12CipherSuite,
    TlsKeyExchangeGroup, TlsKeyExchangePreference, TlsVersions, decode_ech_config_list_text,
    decode_server_ech_keys_text,
};

const MAX_ECH_CONFIG_FILE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::native) struct ClientEchFlags(u8);

impl ClientEchFlags {
    pub(in crate::native) const ALLOW_DEFERRED_SNI: u8 = 1 << 0;
    pub(in crate::native) const QUIC_CARRIER: u8 = 1 << 1;
    pub(in crate::native) const SUPPORTS_TLS13_MAX: u8 = 1 << 2;
    pub(in crate::native) const FINGERPRINT_INHERITED: u8 = 1 << 3;
    pub(in crate::native) const HAS_DETOUR: u8 = 1 << 4;
    pub(in crate::native) const DISABLE_SNI: u8 = 1 << 5;

    pub(in crate::native) const fn empty() -> Self {
        Self(0)
    }

    pub(in crate::native) const fn with(mut self, bit: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
        self
    }

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

pub(in crate::native) struct ClientEchContext<'a> {
    pub(in crate::native) directory: Option<&'a Path>,
    pub(in crate::native) effective_sni: Option<&'a str>,
    /// The effective TLS fingerprint (explicit or inherited from
    /// `general.defaults.outbound.fingerprint`); `None` is `"rustls"`.
    pub(in crate::native) fingerprint: Option<BrowserFingerprint>,
    pub(in crate::native) dns: Option<&'a mut DnsReferences>,
    pub(in crate::native) flags: ClientEchFlags,
}


pub(in crate::native) struct ClientHelloOverrideFields {
    pub(in crate::native) disable_pq_key_exchange: bool,
    pub(in crate::native) key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
    pub(in crate::native) tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    pub(in crate::native) groups_path: String,
    pub(in crate::native) suites_path: String,
}

type CryptoOverrideArrays = (
    Option<Box<[TlsKeyExchangeGroup]>>,
    Option<Box<[Tls12CipherSuite]>>,
    String,
    String,
);

fn parse_crypto_override_arrays(
    settings: &mut JsonObject,
) -> Result<CryptoOverrideArrays, ConfigError> {
    let groups_path = settings.field_path("keyExchangeGroups");
    let key_exchange_groups = if let Some(val) = settings.take_exact("keyExchangeGroups") {
        let mut seen = HashSet::new();
        let list = array_entries(val, &groups_path, |entry, ep| {
            let token = string(entry, ep)?;
            let group = TlsKeyExchangeGroup::parse(&token)
                .ok_or_else(|| invalid(ep, "unknown keyExchangeGroups entry"))?;
            if !seen.insert(group) {
                return Err(invalid(ep, "duplicate keyExchangeGroups entry"));
            }
            Ok(group)
        })?;
        Some(list)
    } else {
        None
    };
    let suites_path = settings.field_path("cipherSuites");
    let tls12_cipher_suites = if let Some(val) = settings.take_exact("cipherSuites") {
        let mut seen = HashSet::new();
        let list = array_entries(val, &suites_path, |entry, ep| {
            let token = string(entry, ep)?;
            let suite = Tls12CipherSuite::parse_iana(&token)
                .ok_or_else(|| invalid(ep, "unknown or unsupported TLS 1.2 cipherSuites entry"))?;
            if !seen.insert(suite) {
                return Err(invalid(ep, "duplicate cipherSuites entry"));
            }
            Ok(suite)
        })?;
        Some(list)
    } else {
        None
    };
    Ok((
        key_exchange_groups,
        tls12_cipher_suites,
        groups_path,
        suites_path,
    ))
}

pub(in crate::native) fn parse_client_hello_overrides(
    settings: &mut JsonObject,
) -> Result<ClientHelloOverrideFields, ConfigError> {
    let disable_pq_path = settings.field_path("disablePqKeyExchange");
    let disable_pq_key_exchange = optional_bool(settings, "disablePqKeyExchange")?.unwrap_or(false);
    let (key_exchange_groups, tls12_cipher_suites, groups_path, suites_path) =
        parse_crypto_override_arrays(settings)?;
    if disable_pq_key_exchange
        && key_exchange_groups
            .as_deref()
            .is_some_and(|groups| groups.iter().any(|g| g.is_pq()))
    {
        return Err(invalid(
            &disable_pq_path,
            "disablePqKeyExchange cannot be combined with PQ keyExchangeGroups",
        ));
    }
    Ok(ClientHelloOverrideFields {
        disable_pq_key_exchange,
        key_exchange_groups,
        tls12_cipher_suites,
        groups_path,
        suites_path,
    })
}

pub(in crate::native) fn parse_ktls(
    settings: &mut JsonObject,
    has_detour: bool,
    is_pure_udp_or_unix: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<KtlsPlan, ConfigError> {
    let ktls_path = settings.field_path("ktls");
    let Some(mut obj) = take_object(settings, "ktls")? else {
        return Ok(KtlsPlan::default());
    };
    let tx = optional_bool(&mut obj, "tx")?.unwrap_or(false);
    let rx = optional_bool(&mut obj, "rx")?.unwrap_or(false);
    obj.finish()?;
    let plan = KtlsPlan { tx, rx };
    if plan.is_enabled() {
        if has_detour {
            return Err(invalid(
                &ktls_path,
                "ktls cannot be enabled when outbound dial.detour is configured",
            ));
        }
        if is_pure_udp_or_unix {
            warnings.push(ConfigWarning {
                path: ktls_path,
                message: "ktls is only supported on native TCP/REALITY connections; ignoring ktls on UDP/Unix carrier".into(),
            });
            return Ok(KtlsPlan::default());
        }
    }
    Ok(plan)
}

pub(in crate::native) fn parse_key_log_file(
    settings: &mut JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<Box<str>>, ConfigError> {
    let field_path = settings.field_path("keyLogFile");
    let Some(raw) = optional_string(settings, "keyLogFile")? else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(invalid(
            &field_path,
            "keyLogFile must be a valid non-empty file path",
        ));
    }
    let resolved = material_path(&raw, &field_path, directory)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(resolved.as_ref())
        .map_err(|_| invalid(&field_path, "cannot open keyLogFile for append"))?;
    warnings.push(ConfigWarning {
        path: field_path,
        message: "high severity: TLS keyLogFile is enabled; session keys written to this file allow decrypting all TLS traffic on this handler".into(),
    });
    Ok(Some(resolved))
}

pub(in crate::native) struct ServerTlsExtras {
    pub(in crate::native) reject_unknown_sni: bool,
    pub(in crate::native) key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
    pub(in crate::native) key_exchange_preference: TlsKeyExchangePreference,
    pub(in crate::native) tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    pub(in crate::native) ech: Option<ServerEchPlan>,
    pub(in crate::native) ktls: KtlsPlan,
    pub(in crate::native) key_log_file: Option<Box<str>>,
}

impl ServerTlsExtras {
    pub(in crate::native) fn apply_to(self, plan: crate::TlsPlan) -> crate::TlsPlan {
        plan.with_reject_unknown_sni(self.reject_unknown_sni)
            .with_server_crypto_overrides(
                self.key_exchange_groups,
                self.tls12_cipher_suites,
                self.key_exchange_preference,
            )
            .with_server_ech(self.ech)
            .with_server_ktls(self.ktls)
            .with_server_key_log_file(self.key_log_file)
    }
}

pub(in crate::native) fn parse_server_tls_common_extras(
    settings: &mut JsonObject,
    versions: &mut TlsVersions,
    min_version_explicit: bool,
    is_pure_udp_or_unix: bool,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ServerTlsExtras, ConfigError> {
    let reject_unknown_sni = optional_bool(settings, "rejectUnknownSni")?.unwrap_or(false);
    let pref_path = settings.field_path("keyExchangePreference");
    let (key_exchange_preference, pref_explicit) = match optional_string(
        settings,
        "keyExchangePreference",
    )? {
        Some(token) => {
            let parsed = TlsKeyExchangePreference::parse(&token).ok_or_else(|| {
                invalid(
                    &pref_path,
                    "keyExchangePreference must be \"offeredKeyShare\", \"preferStrongerTier\", or \"serverOrder\"",
                )
            })?;
            (parsed, true)
        }
        None => (TlsKeyExchangePreference::OfferedKeyShare, false),
    };
    let (key_exchange_groups, tls12_cipher_suites, groups_path, suites_path) =
        parse_crypto_override_arrays(settings)?;
    let mut overrides = ClientHelloOverrideFields {
        disable_pq_key_exchange: false,
        key_exchange_groups,
        tls12_cipher_suites,
        groups_path,
        suites_path,
    };
    validate_and_finalize_client_hello_overrides(
        versions,
        min_version_explicit,
        &mut overrides,
        warnings,
    )?;
    if *versions == TlsVersions::Tls12
        && pref_explicit
        && key_exchange_preference != TlsKeyExchangePreference::OfferedKeyShare
    {
        warnings.push(ConfigWarning {
            path: pref_path.clone(),
            message: "keyExchangePreference has no effect when maxVersion is \"1.2\" (TLS 1.2 always selects the first mutually supported group in server order)".into(),
        });
    }
    if key_exchange_preference == TlsKeyExchangePreference::PreferStrongerTier
        && let Some(groups) = overrides.key_exchange_groups.as_deref()
        && !groups.is_empty()
    {
        let first_tier = groups[0].security_tier();
        if groups.iter().all(|g| g.security_tier() == first_tier) {
            warnings.push(ConfigWarning {
                path: pref_path,
                message: "keyExchangePreference \"preferStrongerTier\" behaves identically to \"offeredKeyShare\" when keyExchangeGroups only contains a single security tier".into(),
            });
        }
    }
    let ech = parse_server_ech(settings, *versions, directory, warnings)?;
    let ktls = parse_ktls(settings, false, is_pure_udp_or_unix, warnings)?;
    let key_log_file = parse_key_log_file(settings, directory, warnings)?;
    Ok(ServerTlsExtras {
        reject_unknown_sni,
        key_exchange_groups: overrides.key_exchange_groups,
        key_exchange_preference,
        tls12_cipher_suites: overrides.tls12_cipher_suites,
        ech,
        ktls,
        key_log_file,
    })
}

pub(in crate::native) fn warn_pq_vision_bypass(
    security: &StreamSecurityPlan,
    path: String,
    warnings: &mut Vec<ConfigWarning>,
) {
    match security {
        StreamSecurityPlan::Tls(tls) => {
            let groups = tls
                .raw_server()
                .and_then(|s| s.key_exchange_groups())
                .or_else(|| tls.raw_client().and_then(|c| c.key_exchange_groups()));
            if let Some(groups) = groups
                && !groups.is_empty()
                && groups.iter().all(|g| g.is_pq())
            {
                warnings.push(ConfigWarning {
                    path,
                    message: "high severity: TLS pure post-quantum keyExchangeGroups combined with flow \"vision\" causes inner TLS 1.3 traffic to bypass outer PQ encryption after 0x02 direct splice".into(),
                });
            }
        }
        StreamSecurityPlan::Reality(crate::RealityPlan::Server(server))
            if server.require_pq_key_exchange() =>
        {
            let reality_path = path
                .strip_suffix("keyExchangeGroups")
                .map_or(path.clone(), |prefix| {
                    format!("{prefix}requirePqKeyExchange")
                });
            warnings.push(ConfigWarning {
                path: reality_path,
                message: "high severity: REALITY requirePqKeyExchange combined with flow \"vision\" causes inner TLS 1.3 traffic to bypass outer PQ encryption after 0x02 direct splice".into(),
            });
        }
        StreamSecurityPlan::None | StreamSecurityPlan::Reality(_) => {}
    }
}

pub(in crate::native) fn parse_server_ech(
    settings: &mut JsonObject,
    versions: TlsVersions,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<ServerEchPlan>, ConfigError> {
    let ech_path = settings.field_path("ech");
    let Some(mut obj) = take_object(settings, "ech")? else {
        return Ok(None);
    };
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let key_file_path = obj.field_path("keyFile");
    let key_file = optional_string(&mut obj, "keyFile")?;
    let key_path = obj.field_path("key");
    let inline_key = match obj.take_exact("key") {
        None => None,
        Some(Value::String(text)) => Some(text),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(invalid(&key_path, "ech.key array must not be empty"));
            }
            let mut lines = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                lines.push(string(item, &format!("{key_path}[{idx}]"))?);
            }
            Some(lines.join("\n"))
        }
        Some(_) => return Err(wrong_type(&key_path, "string or string array")),
    };
    let auto_reload_path = obj.field_path("autoReload");
    let auto_reload = optional_bool(&mut obj, "autoReload")?;
    obj.finish()?;

    if !enabled {
        if key_file.is_some() || inline_key.is_some() || auto_reload.is_some() {
            warnings.push(ConfigWarning {
                path: ech_path,
                message: "server ech.enabled is false; ignoring key/keyFile/autoReload fields".into(),
            });
        }
        return Ok(None);
    }

    if versions == TlsVersions::Tls12 {
        return Err(invalid(
            &enabled_path,
            "server ECH requires TLS maxVersion >= \"1.3\"",
        ));
    }

    match (key_file, inline_key) {
        (Some(_), Some(_)) => Err(invalid(
            &key_path,
            "server ech.keyFile and ech.key are mutually exclusive",
        )),
        (None, None) => Err(invalid(
            &ech_path,
            "server ECH requires either ech.keyFile or ech.key when enabled",
        )),
        (Some(file), None) => {
            let resolved = material_path(&file, &key_file_path, directory)?;
            let path = PathBuf::from(resolved.as_ref());
            let text = read_bounded_ech_file_labeled(&path, &key_file_path, true)?;
            let (keys, retry_config_list) =
                decode_server_ech_keys_text(&text).map_err(|reason| invalid(&key_file_path, reason))?;
            Ok(Some(ServerEchPlan {
                source: ServerEchSource::File {
                    path,
                    auto_reload: auto_reload.unwrap_or(true),
                    initial_keys: keys.into_boxed_slice(),
                    initial_retry_config_list: retry_config_list.into_boxed_slice(),
                },
            }))
        }
        (None, Some(text)) => {
            if auto_reload == Some(true) {
                return Err(invalid(
                    &auto_reload_path,
                    "inline server ech.key does not support autoReload: true",
                ));
            }
            let (keys, retry_config_list) =
                decode_server_ech_keys_text(&text).map_err(|reason| invalid(&key_path, reason))?;
            Ok(Some(ServerEchPlan {
                source: ServerEchSource::Inline {
                    keys: keys.into_boxed_slice(),
                    retry_config_list: retry_config_list.into_boxed_slice(),
                },
            }))
        }
    }
}

pub(in crate::native) fn validate_and_finalize_client_hello_overrides(
    versions: &mut TlsVersions,
    min_version_explicit: bool,
    overrides: &mut ClientHelloOverrideFields,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if let Some(groups) = overrides.key_exchange_groups.as_deref() {
        let any_pq = groups.iter().any(|g| g.is_pq());
        let all_pq = groups.iter().all(|g| g.is_pq());
        if any_pq && *versions == TlsVersions::Tls12 {
            return Err(invalid(
                &overrides.groups_path,
                "post-quantum keyExchangeGroups require TLS maxVersion \"1.3\"",
            ));
        }
        if all_pq {
            if min_version_explicit && *versions != TlsVersions::Tls13 {
                return Err(invalid(
                    &overrides.groups_path,
                    "PQ-only keyExchangeGroups cannot be paired with explicit minVersion \"1.2\"",
                ));
            }
            *versions = TlsVersions::Tls13;
        }
    }
    if overrides.tls12_cipher_suites.is_some() && *versions == TlsVersions::Tls13 {
        warnings.push(ConfigWarning {
            path: overrides.suites_path.clone(),
            message: "cipherSuites only applies to TLS 1.2 and has no effect when effective minVersion is 1.3".into(),
        });
    }
    Ok(())
}

pub(in crate::native) fn validate_and_warn_fingerprint_override(
    fp: BrowserFingerprint,
    versions: TlsVersions,
    overrides: &ClientHelloOverrideFields,
    fingerprint_path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if fp.is_frozen_template() && versions == TlsVersions::Tls12 {
        let msg = match fp {
            BrowserFingerprint::Chrome133 => "TLS fingerprint \"chrome\" requires TLS 1.3 support and cannot be combined with maxVersion \"1.2\" (use \"rustls\" or \"randomized\")",
            BrowserFingerprint::Firefox148 => "TLS fingerprint \"firefox\" requires TLS 1.3 support and cannot be combined with maxVersion \"1.2\" (use \"rustls\" or \"randomized\")",
            BrowserFingerprint::Safari26_3 => "TLS fingerprint \"safari\" requires TLS 1.3 support and cannot be combined with maxVersion \"1.2\" (use \"rustls\" or \"randomized\")",
            BrowserFingerprint::Golang1_26_8 => "TLS fingerprint \"golang\" requires TLS 1.3 support and cannot be combined with maxVersion \"1.2\" (use \"rustls\" or \"randomized\")",
            BrowserFingerprint::Randomized | BrowserFingerprint::RandomizedStrongShare => {
                "randomized fingerprints support TLS 1.2"
            }
        };
        return Err(invalid(fingerprint_path, msg));
    }
    if fp.is_randomized() {
        if let Some(groups) = overrides.key_exchange_groups.as_deref() {
            if groups.iter().any(|g| !g.is_randomized_modern_pool()) {
                return Err(invalid(
                    &overrides.groups_path,
                    "randomized fingerprint only permits the nine modern negotiable keyExchangeGroups",
                ));
            }
            if fp == BrowserFingerprint::RandomizedStrongShare
                && versions != TlsVersions::Tls12
                && !groups.iter().any(|g| g.is_strong_tls13_group())
            {
                return Err(invalid(
                    &overrides.groups_path,
                    "randomizedStrongShare with TLS 1.3 requires at least one >= P-384 or PQ keyExchangeGroups entry",
                ));
            }
        }
        if let Some(suites) = overrides.tls12_cipher_suites.as_deref()
            && suites.iter().any(|s| !s.is_modern_ecdhe_aead())
        {
            return Err(invalid(
                &overrides.suites_path,
                "randomized fingerprint only permits modern TLS 1.2 ECDHE AEAD cipherSuites (forbids CBC-SHA1, static RSA, and 3DES)",
            ));
        }
    }
    if overrides.key_exchange_groups.is_some() || overrides.tls12_cipher_suites.is_some() {
        warnings.push(ConfigWarning {
            path: fingerprint_path.to_owned(),
            message: "explicit keyExchangeGroups or cipherSuites overrides the selected fingerprint profile".into(),
        });
    }
    Ok(())
}

pub(in crate::native) fn native_fingerprint_name(fp: BrowserFingerprint) -> &'static str {
    match fp {
        BrowserFingerprint::Golang1_26_8 => "golang",
        BrowserFingerprint::Chrome133 => "chrome",
        BrowserFingerprint::Firefox148 => "firefox",
        BrowserFingerprint::Safari26_3 => "safari",
        BrowserFingerprint::Randomized => "randomized",
        BrowserFingerprint::RandomizedStrongShare => "randomizedStrongShare",
    }
}

pub(in crate::native) fn hostname(value: &str, path: &str) -> Result<String, ConfigError> {
    weneed_routing_core::DomainName::from_hostname(value)
        .map(|domain| domain.as_str().to_owned())
        .map_err(|_| invalid(path, "invalid UTS #46 hostname"))
}

#[allow(
    clippy::too_many_lines,
    reason = "parses static inline/file and dynamic DNS client ECH settings and validates mutual exclusions"
)]
pub(in crate::native) fn parse_client_ech(
    mut obj: JsonObject,
    ctx: ClientEchContext<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<ClientEchPlan>, ConfigError> {
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let outer_alpn_path = obj.field_path("outerAlpn");
    let raw_outer_alpn = obj.take_exact("outerAlpn");
    let allow_path = obj.field_path("allowNoRecordFallback");
    let allow_no_record_fallback = optional_bool(&mut obj, "allowNoRecordFallback")?;
    let config_path = obj.field_path("config");
    let inline_config = optional_string(&mut obj, "config")?;
    let file_path = obj.field_path("configFile");
    let config_file = optional_string(&mut obj, "configFile")?;
    let reload_path = obj.field_path("autoReload");
    let auto_reload = optional_bool(&mut obj, "autoReload")?;
    let qname_path = obj.field_path("queryServerName");
    let query_server_name = optional_string(&mut obj, "queryServerName")?;
    let resolver_path = obj.field_path("domainResolver");
    let domain_resolver_tag = optional_string(&mut obj, "domainResolver")?;
    let ech_path = obj.path().to_owned();
    obj.finish()?;

    if !enabled {
        if raw_outer_alpn.is_some()
            || allow_no_record_fallback.is_some()
            || inline_config.is_some()
            || config_file.is_some()
            || auto_reload.is_some()
            || query_server_name.is_some()
            || domain_resolver_tag.is_some()
        {
            warnings.push(ConfigWarning {
                path: ech_path,
                message: "ech subfields are ignored while ech.enabled is false".into(),
            });
        }
        return Ok(None);
    }

    if !ctx.flags.has(ClientEchFlags::SUPPORTS_TLS13_MAX) {
        return Err(invalid(
            &enabled_path,
            "client ECH requires TLS maxVersion \"1.3\"",
        ));
    }
    if ctx.flags.has(ClientEchFlags::DISABLE_SNI) {
        return Err(invalid(
            &enabled_path,
            "client ECH cannot be combined with disableSni: true",
        ));
    }
    match ctx.fingerprint {
        // chrome / firefox / golang / randomized and the default rustls fingerprint
        // support real ECH. Safari stays fail-closed until a macOS Safari ECH capture defines
        // its Outer/Inner split.
        Some(BrowserFingerprint::Safari26_3)
            if ctx.flags.has(ClientEchFlags::FINGERPRINT_INHERITED) =>
        {
            return Err(invalid(
                &enabled_path,
                "client ECH cannot use the fingerprint \"safari\" inherited from general.defaults.outbound.fingerprint; set security.settings.fingerprint explicitly to \"chrome\", \"firefox\", \"golang\", \"randomized\" or \"rustls\"",
            ));
        }
        Some(BrowserFingerprint::Safari26_3) => {
            return Err(invalid(
                &enabled_path,
                "fingerprint \"safari\" cannot be combined with configured ECH",
            ));
        }
        None
        | Some(
            BrowserFingerprint::Chrome133
            | BrowserFingerprint::Firefox148
            | BrowserFingerprint::Golang1_26_8
            | BrowserFingerprint::Randomized
            | BrowserFingerprint::RandomizedStrongShare,
        ) => {}
    }

    let outer_alpn = match raw_outer_alpn {
        None => ClientEchOuterAlpn::DefaultCarrier,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                if ctx.flags.has(ClientEchFlags::QUIC_CARRIER) {
                    return Err(invalid(
                        &outer_alpn_path,
                        "QUIC TLS forbids empty ech.outerAlpn []",
                    ));
                }
                ClientEchOuterAlpn::Omit
            } else {
                if items.len() > 16 {
                    return Err(invalid(
                        &outer_alpn_path,
                        "ech.outerAlpn cannot contain more than 16 entries",
                    ));
                }
                let mut seen = HashSet::new();
                let mut out = Vec::with_capacity(items.len());
                for (index, item) in items.into_iter().enumerate() {
                    let item_path = format!("{outer_alpn_path}[{index}]");
                    let token = string(item, &item_path)?;
                    if token.is_empty()
                        || token.len() > 255
                        || token.bytes().any(|b| b <= b' ' || b == 0x7f)
                    {
                        return Err(invalid(
                            &item_path,
                            "ech.outerAlpn entries must be non-empty ASCII ALPN tokens up to 255 bytes",
                        ));
                    }
                    if !seen.insert(token.clone()) {
                        return Err(invalid(&item_path, "duplicate ech.outerAlpn token"));
                    }
                    out.push(token.into_boxed_str());
                }
                ClientEchOuterAlpn::Explicit(out.into_boxed_slice())
            }
        }
        Some(_) => return Err(wrong_type(&outer_alpn_path, "array")),
    };

    if let Some(s) = &inline_config
        && s.trim().is_empty()
    {
        return Err(invalid(&config_path, "ech.config must not be empty"));
    }
    if let Some(s) = &config_file
        && s.trim().is_empty()
    {
        return Err(invalid(&file_path, "ech.configFile must not be empty"));
    }
    if let Some(s) = &query_server_name
        && s.trim().is_empty()
    {
        return Err(invalid(
            &qname_path,
            "ech.queryServerName must not be empty",
        ));
    }
    if let Some(s) = &domain_resolver_tag
        && s.trim().is_empty()
    {
        return Err(invalid(
            &resolver_path,
            "ech.domainResolver must be a non-empty resolver tag",
        ));
    }

    if inline_config.is_some() && config_file.is_some() {
        return Err(invalid(
            &file_path,
            "ech.config and ech.configFile are mutually exclusive",
        ));
    }
    let has_static = inline_config.is_some() || config_file.is_some();
    if has_static && (query_server_name.is_some() || domain_resolver_tag.is_some()) {
        return Err(invalid(
            if query_server_name.is_some() {
                &qname_path
            } else {
                &resolver_path
            },
            "static ECH config cannot be combined with queryServerName or domainResolver",
        ));
    }

    if has_static {
        if allow_no_record_fallback == Some(true) {
            return Err(invalid(
                &allow_path,
                "allowNoRecordFallback is only allowed in dynamic DNS ECH mode",
            ));
        }
        if let Some(text) = inline_config {
            if auto_reload == Some(true) {
                return Err(invalid(
                    &reload_path,
                    "autoReload is only supported with ech.configFile",
                ));
            }
            if auto_reload == Some(false) {
                warnings.push(ConfigWarning {
                    path: reload_path,
                    message: "autoReload is ignored for inline ech.config".into(),
                });
            }
            let (bytes, public_names) = decode_ech_config_list_text(&text)
                .map_err(|reason| invalid(&config_path, reason))?;
            return Ok(Some(ClientEchPlan {
                source: ClientEchSource::StaticInline {
                    config_list: bytes.into(),
                    public_names: public_names.into_boxed_slice(),
                },
                outer_alpn,
                allow_no_record_fallback: false,
            }));
        }
        let Some(file_str) = config_file else {
            return Err(invalid(
                &ech_path,
                "static ECH requires ech.config or ech.configFile",
            ));
        };
        let resolved = material_path(&file_str, &file_path, ctx.directory)?;
        let resolved_path = PathBuf::from(resolved.as_ref());
        let file_text = read_bounded_ech_file(&resolved_path, &file_path)?;
        let (bytes, public_names) = decode_ech_config_list_text(&file_text)
            .map_err(|reason| invalid(&file_path, reason))?;
        return Ok(Some(ClientEchPlan {
            source: ClientEchSource::StaticFile {
                path: resolved_path,
                initial_config_list: bytes.into(),
                initial_public_names: public_names.into_boxed_slice(),
                auto_reload: auto_reload.unwrap_or(true),
            },
            outer_alpn,
            allow_no_record_fallback: false,
        }));
    }

    if auto_reload == Some(true) {
        return Err(invalid(
            &reload_path,
            "autoReload is only supported with ech.configFile",
        ));
    }
    if auto_reload == Some(false) {
        warnings.push(ConfigWarning {
            path: reload_path,
            message: "autoReload is ignored in dynamic DNS ECH mode".into(),
        });
    }
    let allow_fallback = allow_no_record_fallback.unwrap_or(false);
    if allow_fallback {
        warnings.push(ConfigWarning {
            path: allow_path,
            message: "allowNoRecordFallback permits plaintext TLS only if DNS HTTPS succeeds without ech parameter".into(),
        });
    }
    let qname = if let Some(qname) = query_server_name {
        if qname.parse::<IpAddr>().is_ok() {
            return Err(invalid(
                &qname_path,
                "ech.queryServerName must be a DNS domain name, not an IP address",
            ));
        }
        hostname(&qname, &qname_path)?.into_boxed_str()
    } else if let Some(sni) = ctx.effective_sni {
        if sni.is_empty() || sni.parse::<IpAddr>().is_ok() {
            return Err(invalid(
                &enabled_path,
                "dynamic ECH requires ech.queryServerName when serverName is an IP address or absent",
            ));
        }
        hostname(sni, &enabled_path)?.into_boxed_str()
    } else if ctx.flags.has(ClientEchFlags::ALLOW_DEFERRED_SNI) {
        Box::<str>::default()
    } else {
        return Err(invalid(
            &enabled_path,
            "dynamic ECH requires ech.queryServerName or a non-empty domain serverName",
        ));
    };

    let (domain_resolver, resolver_tag) = match (domain_resolver_tag, ctx.dns) {
        (Some(tag), Some(dns)) => (
            Some(dns.link_ech_resolver(&tag, &resolver_path)?),
            Some(tag.into_boxed_str()),
        ),
        (Some(tag), None) => (None, Some(tag.into_boxed_str())),
        (None, _) => {
            if ctx.flags.has(ClientEchFlags::HAS_DETOUR) {
                warnings.push(ConfigWarning {
                    path: ech_path,
                    message: "dynamic ECH with detour omits ech.domainResolver; query uses local DNS rules/final and may leak the query domain".into(),
                });
            }
            (None, None)
        }
    };

    Ok(Some(ClientEchPlan {
        source: ClientEchSource::DynamicDns {
            query_server_name: qname,
            domain_resolver,
            domain_resolver_tag: resolver_tag,
        },
        outer_alpn,
        allow_no_record_fallback: allow_fallback,
    }))
}

fn read_bounded_ech_file(path: &Path, err_path: &str) -> Result<String, ConfigError> {
    read_bounded_ech_file_labeled(path, err_path, false)
}

fn read_bounded_ech_file_labeled(
    path: &Path,
    err_path: &str,
    is_server: bool,
) -> Result<String, ConfigError> {
    let open_err = if is_server {
        "failed to open ECH keyFile"
    } else {
        "failed to open ECH configFile"
    };
    let read_err = if is_server {
        "failed to read ECH keyFile"
    } else {
        "failed to read ECH configFile"
    };
    let size_err = if is_server {
        "ECH keyFile exceeds 256 KiB size limit"
    } else {
        "ECH configFile exceeds 256 KiB size limit"
    };
    let utf8_err = if is_server {
        "ECH keyFile must be valid UTF-8 text"
    } else {
        "ECH configFile must be valid UTF-8 text"
    };
    let file = std::fs::File::open(path).map_err(|_| invalid(err_path, open_err))?;
    let mut buf = Vec::new();
    file.take(MAX_ECH_CONFIG_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| invalid(err_path, read_err))?;
    if buf.len() > MAX_ECH_CONFIG_FILE_BYTES {
        return Err(invalid(err_path, size_err));
    }
    String::from_utf8(buf).map_err(|_| invalid(err_path, utf8_err))
}
