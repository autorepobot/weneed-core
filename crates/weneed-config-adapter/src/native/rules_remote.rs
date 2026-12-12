// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use weneed_routing_core::{
    Condition, DnsResolverId, DomainName, LiveIpSet, LiveRuleSet, MmdbDatabase, SharedRouteEnv,
};

use super::super::certificates::Certificates;
use super::super::dns::DnsReferences;
use super::super::security::{
    ClientEchContext, ClientEchFlags, hostname, native_fingerprint_name, parse_client_ech,
    parse_client_hello_overrides, parse_client_verification_fields, parse_key_log_file,
    parse_ktls, validate_and_finalize_client_hello_overrides,
    validate_and_warn_fingerprint_override, warn_browser_alpn_deviation,
};
use super::super::{
    integer, invalid, optional_bool, optional_string, required_string, take_object, wrong_type,
};
use super::{RulePayloadFormat, parse_payload_bytes};
use crate::fingerprint::parse_native_browser_fingerprint;
use crate::json::{JsonObject, field_path};
use crate::tls::encode_tls_material_identity;
use crate::{
    BrowserFingerprint, ClientEchOuterAlpn, ClientEchPlan, ClientEchSource, ConfigError,
    ConfigWarning, KtlsPlan, NativeStatePlan, StaticTlsMaterial, Tls12CipherSuite,
    TlsKeyExchangeGroup, TlsVersions,
};
pub use crate::RemoteTlsTrustExpr;

const MAX_REMOTE_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_REMOTE_UPDATE_INTERVAL_SECS: u64 = 86_400;
const DEFAULT_REMOTE_TIMEOUT_SECS: u64 = 30;

/// HTTP origin tuple `(https, canonical_host, effective_port)`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RemoteOrigin {
    pub https: bool,
    pub host: Box<str>,
    pub port: u16,
}

impl RemoteOrigin {
    /// Parses a URL origin tuple for cross-Origin redirect comparison.
    #[must_use]
    pub fn same_origin(&self, other: &Self) -> bool {
        self == other
    }
}

/// Custom request headers preserving order/values while redacting secrets in `Debug`.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct RedactedHeaders {
    headers: BTreeMap<String, Box<[String]>>,
}

impl RedactedHeaders {
    /// Iterates `(lowercase_name, values)` pairs for wire construction or HMAC input.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.headers
            .iter()
            .map(|(name, values)| (name.as_str(), values.as_ref()))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }
}

impl fmt::Debug for RedactedHeaders {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = formatter.debug_map();
        for name in self.headers.keys() {
            map.entry(name, &"[redacted]");
        }
        map.finish()
    }
}

/// Configured client TLS policy for one remote HTTPS rule-set download.
#[allow(
    clippy::struct_excessive_bools,
    reason = "remote client TLS plan stores orthogonal PQ, session-ticket, trust-reload, and insecure verification flags"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRemoteTlsPlan {
    pub fingerprint: Option<BrowserFingerprint>,
    pub disable_pq_key_exchange: bool,
    pub key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
    pub tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    pub versions: TlsVersions,
    pub session_tickets: bool,
    pub alpn: Option<Box<[Box<str>]>>,
    pub server_name: Option<Box<str>>,
    pub verify_server_names: Option<Box<[Box<str>]>>,
    pub trust: Option<RemoteTlsTrustExpr>,
    pub trust_auto_reload: bool,
    pub client_cert: Option<Arc<StaticTlsMaterial>>,
    pub insecure: bool,
    pub ech: Option<ClientEchPlan>,
    pub ktls: KtlsPlan,
    pub key_log_file: Option<Box<str>>,
}

/// Parsed, runtime-reusable rule-set payload representation & size budget.
#[derive(Clone, Debug)]
pub struct NativeRuleSetFormatPlan {
    pub(super) tag: Box<str>,
    pub(super) path_hint: Box<str>,
    pub(super) max_size_bytes: u64,
    pub(super) format: RulePayloadFormat,
}

/// In-memory result returned by [`NativeRuleSetFormatPlan::parse_bytes`].
#[derive(Debug)]
pub struct ParsedRuleSetPayload {
    pub condition: Arc<Condition>,
    pub is_empty: bool,
    pub warnings: Vec<String>,
    pub mmdb: Option<Arc<MmdbDatabase>>,
}

impl NativeRuleSetFormatPlan {
    /// Returns the configured maximum raw and expanded byte limit for this declaration.
    #[must_use]
    pub const fn max_size_bytes(&self) -> u64 {
        self.max_size_bytes
    }

    /// Reports whether this format uses an MMDB binary database.
    #[must_use]
    pub const fn is_mmdb(&self) -> bool {
        matches!(self.format, RulePayloadFormat::Mmdb { .. })
    }

    /// Parses in-memory bytes (cache, `initialPath`, HTTP body, or reloaded local file) without disk I/O.
    ///
    /// # Errors
    /// Rejects oversized, corrupt, or format-invalid rule-set payloads.
    pub fn parse_bytes(
        &self,
        bytes: &[u8],
        shared_mmdb: Option<&Arc<MmdbDatabase>>,
    ) -> Result<ParsedRuleSetPayload, String> {
        parse_payload_bytes(
            &self.tag,
            &self.path_hint,
            &self.format,
            self.max_size_bytes,
            bytes,
            shared_mmdb,
        )
    }
}

/// Reload plan emitted for `local` rule sets configured with `autoReload: true`.
#[derive(Clone, Debug)]
pub struct NativeLocalReloadPlan {
    pub tag: Box<str>,
    pub path: PathBuf,
    pub format: NativeRuleSetFormatPlan,
    pub live: Arc<LiveRuleSet>,
    pub safety_consumers: Box<[Arc<LiveIpSet>]>,
}

/// Single declared remote rule set inside a shared [`NativeRemoteGroupPlan`].
#[derive(Clone, Debug)]
pub struct NativeRemoteDeclarationPlan {
    pub tag: Box<str>,
    pub format: NativeRuleSetFormatPlan,
    pub update_interval: Option<Duration>,
    pub timeout: Duration,
    pub initial_path: Option<PathBuf>,
    pub cache_path: Option<PathBuf>,
    pub referenced: bool,
    pub live: Arc<LiveRuleSet>,
    pub safety_consumers: Box<[Arc<LiveIpSet>]>,
}

/// Deduplicated fetch/cache group sharing `(canonical_url, fetch_identity_bytes)`.
#[derive(Clone)]
pub struct NativeRemoteGroupPlan {
    pub canonical_url: Box<str>,
    pub origin: RemoteOrigin,
    pub allow_insecure_http: bool,
    pub allow_loopback_http: bool,
    pub timeout: Duration,
    pub headers: RedactedHeaders,
    pub default_user_agent: Box<str>,
    pub tls: Option<NativeRemoteTlsPlan>,
    pub detour_outbound_index: Option<usize>,
    pub detour_tag: Option<Box<str>>,
    pub domain_resolver: Option<DnsResolverId>,
    pub fetch_identity_bytes: Box<[u8]>,
    pub cache_paths: Box<[Option<PathBuf>]>,
    pub initial_paths: Box<[PathBuf]>,
    pub any_referenced: bool,
    pub declarations: Box<[NativeRemoteDeclarationPlan]>,
}

impl fmt::Debug for NativeRemoteGroupPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeRemoteGroupPlan")
            .field("canonical_url", &self.canonical_url)
            .field("origin", &self.origin)
            .field("headers", &self.headers)
            .field("detour_tag", &self.detour_tag)
            .field("domain_resolver", &self.domain_resolver)
            .field("any_referenced", &self.any_referenced)
            .field("declarations", &self.declarations.len())
            .finish_non_exhaustive()
    }
}

/// Side-effect-free runtime plan for dynamic local and remote rule sets.
#[derive(Clone, Debug, Default)]
pub struct NativeRuleRuntimePlan {
    pub state: Option<NativeStatePlan>,
    pub local_reloads: Box<[NativeLocalReloadPlan]>,
    pub remote_groups: Box<[NativeRemoteGroupPlan]>,
    pub shared_route_env: Arc<SharedRouteEnv>,
}

pub(super) struct ParsedRemoteTemplate {
    pub url_template: String,
    pub url_path: String,
    pub allow_insecure_http: Option<bool>,
    pub allow_insecure_http_path: Option<String>,
    pub format: RulePayloadFormat,
    pub max_size_bytes: u64,
    pub update_interval: Option<Duration>,
    pub timeout: Duration,
    pub initial_path_template: Option<(String, String)>,
    pub cache_path_template: Option<(String, String)>,
    pub headers: RedactedHeaders,
    pub tls: Option<NativeRemoteTlsPlan>,
    pub detour: Option<(String, String)>,
    pub domain_resolver: Option<(String, String)>,
}

pub(super) struct StagedRemoteEntry {
    pub tag: Box<str>,
    pub canonical_url: String,
    pub origin: RemoteOrigin,
    pub allow_insecure_http: bool,
    pub allow_loopback_http: bool,
    pub format: NativeRuleSetFormatPlan,
    pub update_interval: Option<Duration>,
    pub timeout: Duration,
    pub initial_path: Option<PathBuf>,
    pub cache_path: Option<PathBuf>,
    pub cache_path_error_field: String,
    pub headers: RedactedHeaders,
    pub default_user_agent: Box<str>,
    pub tls: Option<NativeRemoteTlsPlan>,
    pub detour_tag: Option<(String, String)>,
    pub detour_outbound_index: Option<usize>,
    pub detour_digest: Option<Vec<u8>>,
    pub domain_resolver_tag: Option<(String, String)>,
    pub domain_resolver: Option<DnsResolverId>,
    pub domain_resolver_digest: Option<Vec<u8>>,
    pub ech_domain_resolver_digest: Option<Vec<u8>>,
    pub live: Arc<LiveRuleSet>,
    pub safety_consumers: Vec<Arc<LiveIpSet>>,
}

#[derive(Clone)]
pub(in crate::native) struct ParsedRemoteUrl {
    pub(in crate::native) canonical: String,
    pub(in crate::native) origin: RemoteOrigin,
    pub(in crate::native) is_loopback_literal: bool,
    pub(in crate::native) allow_insecure_http: bool,
}

pub(super) struct RemoteTemplateSpec<'a> {
    pub(super) template: bool,
    pub(super) format: RulePayloadFormat,
    pub(super) max_size_bytes: u64,
    pub(super) directory: Option<&'a Path>,
    pub(super) state_enabled: bool,
}

impl ParsedRemoteTemplate {
    #[allow(
        clippy::too_many_lines,
        reason = "remote rule-set template parser validates URL, initial/cache paths, intervals, headers, TLS, detour, and DNS in one pass"
    )]
    pub(super) fn parse(
        mut object: JsonObject,
        spec: RemoteTemplateSpec<'_>,
        certificates: &mut Certificates<'_>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let RemoteTemplateSpec {
            template,
            format,
            max_size_bytes,
            directory,
            state_enabled,
        } = spec;
        let url_path = object.field_path("url");
        let url_template = required_string(&mut object, "url")?;
        let allow_insecure_http_path = object
            .get_exact("allowInsecureHttp")
            .is_some()
            .then(|| object.field_path("allowInsecureHttp"));
        let allow_insecure_http = optional_bool(&mut object, "allowInsecureHttp")?;

        let select_template = matches!(
            &format,
            RulePayloadFormat::Geodata { select, .. } | RulePayloadFormat::Mmdb { select, .. }
                if select.contains("{tag}")
        );
        if template && !url_template.contains("{tag}") && !select_template {
            return Err(invalid(
                &url_path,
                "remote rule set tags require {tag} in url or select",
            ));
        }
        let url_varies_by_tag = template && url_template.contains("{tag}");

        let initial_path = object.field_path("initialPath");
        let initial_path_template = optional_string(&mut object, "initialPath")?
            .map(|raw| {
                if raw.is_empty() || raw.contains('\0') {
                    return Err(invalid(&initial_path, "expected a non-empty local path"));
                }
                if url_varies_by_tag && !raw.contains("{tag}") {
                    return Err(invalid(
                        &initial_path,
                        "initialPath must include {tag} when remote url varies per tag",
                    ));
                }
                Ok((raw, initial_path.clone()))
            })
            .transpose()?;

        let cache_path = object.field_path("cachePath");
        let cache_path_template = optional_string(&mut object, "cachePath")?
            .map(|raw| {
                if raw.is_empty() || raw.contains('\0') {
                    return Err(invalid(&cache_path, "expected a non-empty local path"));
                }
                if !state_enabled {
                    return Err(invalid(
                        &cache_path,
                        "explicit remote cachePath requires general.state.enabled: true (omit cachePath for stateless containers or set storeSelected/storeMode/storeFakeIp to false)",
                    ));
                }
                if url_varies_by_tag && !raw.contains("{tag}") {
                    return Err(invalid(
                        &cache_path,
                        "cachePath must include {tag} when remote url varies per tag",
                    ));
                }
                Ok((raw, cache_path.clone()))
            })
            .transpose()?;

        let interval_path = object.field_path("updateIntervalSecs");
        let update_interval = match object.take_exact("updateIntervalSecs") {
            Some(value) => {
                let secs = integer(&interval_path, &value)?;
                (secs > 0).then(|| Duration::from_secs(secs))
            }
            None => Some(Duration::from_secs(DEFAULT_REMOTE_UPDATE_INTERVAL_SECS)),
        };

        let timeout_path = object.field_path("timeoutSecs");
        let timeout_secs = match object.take_exact("timeoutSecs") {
            Some(value) => {
                let secs = integer(&timeout_path, &value)?;
                if secs == 0 {
                    return Err(invalid(&timeout_path, "remote rule set timeoutSecs must be positive"));
                }
                secs
            }
            None => DEFAULT_REMOTE_TIMEOUT_SECS,
        };

        let headers = parse_remote_headers(&mut object)?;
        let has_detour = object.get_exact("detour").is_some();
        let tls = if let Some(tls_obj) = take_object(&mut object, "tls")? {
            if !url_template.to_ascii_lowercase().starts_with("https://") {
                return Err(invalid(
                    tls_obj.path(),
                    "tls settings are forbidden on plaintext http:// rule set URLs",
                ));
            }
            Some(parse_remote_tls(tls_obj, certificates, directory, has_detour, warnings)?)
        } else {
            None
        };

        let detour = optional_string(&mut object, "detour")?
            .map(|tag| {
                let path = object.field_path("detour");
                if tag.is_empty() {
                    return Err(invalid(path, "expected a non-empty outbound tag"));
                }
                Ok((tag, path))
            })
            .transpose()?;
        let domain_resolver = optional_string(&mut object, "domainResolver")?
            .map(|tag| {
                let path = object.field_path("domainResolver");
                if tag.is_empty() {
                    return Err(invalid(path, "expected a non-empty resolver tag"));
                }
                Ok((tag, path))
            })
            .transpose()?;

        object.finish()?;
        Ok(Self {
            url_template,
            url_path,
            allow_insecure_http,
            allow_insecure_http_path,
            format,
            max_size_bytes,
            update_interval,
            timeout: Duration::from_secs(timeout_secs),
            initial_path_template,
            cache_path_template,
            headers,
            tls,
            detour,
            domain_resolver,
        })
    }

    pub(super) fn instantiate(
        &self,
        tag: &str,
        tag_path: &str,
        template: bool,
        directory: Option<&Path>,
        default_user_agent: &str,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<StagedRemoteEntry, ConfigError> {
        let expand = |raw: &str| {
            if template {
                raw.replace("{tag}", tag)
            } else {
                raw.to_owned()
            }
        };
        let url_str = expand(&self.url_template);
        let parsed_url = parse_remote_url(
            &url_str,
            &self.url_path,
            self.allow_insecure_http,
            self.allow_insecure_http_path.as_deref(),
            warnings,
        )?;
        if !parsed_url.origin.https && self.tls.is_some() {
            return Err(invalid(
                &self.url_path,
                "tls settings are forbidden on plaintext http:// rule set URLs",
            ));
        }
        let mut instantiated_tls = self.tls.clone();
        if let Some(tls) = instantiated_tls.as_mut() {
            if let Some(ech) = tls.ech.as_mut()
                && let ClientEchSource::DynamicDns { query_server_name, .. } = &mut ech.source
                && query_server_name.is_empty()
            {
                let derived = hostname(parsed_url.origin.host.as_ref(), &format!("{tag_path}.tls.ech"))
                    .map_err(|_| {
                        invalid(
                            format!("{tag_path}.tls.ech"),
                            "dynamic ECH requires ech.queryServerName when serverName and URL host are IP addresses",
                        )
                    })?;
                *query_server_name = derived.into_boxed_str();
            }
            if tls.insecure {
                warnings.push(ConfigWarning {
                    path: format!("{tag_path}.tls.insecure"),
                    message: "high severity: remote rule set disables TLS certificate verification"
                        .into(),
                });
            }
        }
        let format = self.format.expand(tag, template);
        let initial_path = self
            .initial_path_template
            .as_ref()
            .map(|(raw, err_path)| resolve_rule_path(&expand(raw), err_path, directory))
            .transpose()?;
        let cache_path = self
            .cache_path_template
            .as_ref()
            .map(|(raw, err_path)| resolve_rule_path(&expand(raw), err_path, directory))
            .transpose()?;
        let cache_path_error_field = self
            .cache_path_template
            .as_ref()
            .map_or_else(String::new, |(_, p)| p.clone());

        let live = Arc::new(LiveRuleSet::new_unloaded(tag));
        Ok(StagedRemoteEntry {
            tag: tag.into(),
            canonical_url: parsed_url.canonical,
            origin: parsed_url.origin,
            allow_insecure_http: parsed_url.allow_insecure_http,
            allow_loopback_http: parsed_url.is_loopback_literal,
            format: NativeRuleSetFormatPlan {
                tag: tag.into(),
                path_hint: self.url_path.clone().into(),
                max_size_bytes: self.max_size_bytes,
                format,
            },
            update_interval: self.update_interval,
            timeout: self.timeout,
            initial_path,
            cache_path,
            cache_path_error_field,
            headers: self.headers.clone(),
            default_user_agent: default_user_agent.into(),
            tls: instantiated_tls,
            detour_tag: self.detour.clone(),
            detour_outbound_index: None,
            detour_digest: None,
            domain_resolver_tag: self.domain_resolver.clone(),
            domain_resolver: None,
            domain_resolver_digest: None,
            ech_domain_resolver_digest: None,
            live,
            safety_consumers: Vec::new(),
        })
    }
}

pub(in crate::native) fn parse_http_url_basic(
    raw: &str,
    path: &str,
) -> Result<ParsedRemoteUrl, ConfigError> {
    parse_url_with_policy(raw, path, None, None, false, &mut Vec::new())
}

pub(in crate::native) fn parse_remote_url(
    raw: &str,
    path: &str,
    allow_insecure_http: Option<bool>,
    allow_insecure_http_path: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedRemoteUrl, ConfigError> {
    parse_url_with_policy(raw, path, allow_insecure_http, allow_insecure_http_path, true, warnings)
}

fn parse_url_with_policy(
    raw: &str,
    path: &str,
    allow_insecure_http: Option<bool>,
    allow_insecure_http_path: Option<&str>,
    enforce_remote_http_policy: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedRemoteUrl, ConfigError> {
    if raw.is_empty()
        || raw.contains('#')
        || raw.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(invalid(
            path,
            "url must be a valid https/http URL without whitespace or fragments",
        ));
    }
    let Some((scheme_raw, rest)) = raw.split_once("://") else {
        return Err(invalid(path, "url must start with https:// or http://"));
    };
    let https = if scheme_raw.eq_ignore_ascii_case("https") {
        true
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(invalid(path, "url supports only https:// or http://"));
    };

    let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path_and_query) = rest.split_at(split_at);
    if authority.is_empty() {
        return Err(invalid(path, "url requires a host"));
    }
    if authority.contains('@') {
        return Err(invalid(
            path,
            "url must not embed userinfo; pass credentials in headers",
        ));
    }
    let (host_canonical, host_url_text, explicit_port, is_loopback_literal) =
        parse_authority(authority, path)?;
    let port = explicit_port.unwrap_or(if https { 443 } else { 80 });

    let effective_allow_http = if !enforce_remote_http_policy {
        !https
    } else if https {
        if allow_insecure_http == Some(true) {
            warnings.push(ConfigWarning {
                path: allow_insecure_http_path.unwrap_or(path).to_owned(),
                message: "allowInsecureHttp is ignored for https:// remote rule set URLs".into(),
            });
        }
        false
    } else if is_loopback_literal {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "remote rule set uses plaintext loopback HTTP".into(),
        });
        allow_insecure_http.unwrap_or(false)
    } else if allow_insecure_http == Some(true) {
        warnings.push(ConfigWarning {
            path: allow_insecure_http_path.unwrap_or(path).to_owned(),
            message: "high severity: remote rule set uses allowInsecureHttp: true over non-loopback HTTP".into(),
        });
        true
    } else {
        return Err(invalid(
            path,
            "non-loopback http:// remote rule set requires https:// or allowInsecureHttp: true",
        ));
    };

    let pq = if path_and_query.is_empty() {
        "/"
    } else if path_and_query.starts_with('?') {
        // Normalize empty path with query string cleanly.
        ""
    } else {
        path_and_query
    };
    let scheme_str = if https { "https" } else { "http" };
    let default_port = if https { 443 } else { 80 };
    let port_suffix = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let canonical = if pq.is_empty() {
        format!("{scheme_str}://{host_url_text}{port_suffix}/{path_and_query}")
    } else {
        format!("{scheme_str}://{host_url_text}{port_suffix}{pq}")
    };

    Ok(ParsedRemoteUrl {
        canonical,
        origin: RemoteOrigin {
            https,
            host: host_canonical.into(),
            port,
        },
        is_loopback_literal,
        allow_insecure_http: effective_allow_http,
    })
}

fn parse_authority(authority: &str, path: &str) -> Result<(String, String, Option<u16>, bool), ConfigError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_text, tail)) = after_open.split_once(']') else {
            return Err(invalid(path, "malformed IPv6 URL host"));
        };
        let ip = ip_text
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid(path, "invalid IPv6 literal in URL"))?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(invalid(path, "URL IPv6 host cannot be unspecified or multicast"));
        }
        let port = parse_optional_port(tail, path)?;
        let bare = ip.to_string();
        let bracketed = format!("[{bare}]");
        return Ok((bare, bracketed, port, ip == Ipv6Addr::LOCALHOST));
    }
    if authority.matches(':').count() > 1 {
        return Err(invalid(path, "IPv6 URL host must be enclosed in brackets"));
    }
    let (host_text, port) = if let Some((host, tail)) = authority.split_once(':') {
        (host, parse_optional_port(&format!(":{tail}"), path)?)
    } else {
        (authority, None)
    };
    if host_text.is_empty() {
        return Err(invalid(path, "remote rule set url requires a host"));
    }
    if let Ok(ip) = host_text.parse::<Ipv4Addr>() {
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return Err(invalid(path, "URL IPv4 host cannot be unspecified or broadcast"));
        }
        let s = ip.to_string();
        return Ok((s.clone(), s, port, ip == Ipv4Addr::LOCALHOST));
    }
    let domain = DomainName::from_hostname(host_text)
        .map_err(|_| invalid(path, "invalid hostname in remote rule set URL"))?;
    let s = domain.as_str().to_owned();
    Ok((s.clone(), s, port, false))
}

fn parse_optional_port(tail: &str, path: &str) -> Result<Option<u16>, ConfigError> {
    if tail.is_empty() {
        return Ok(None);
    }
    let Some(digits) = tail.strip_prefix(':') else {
        return Err(invalid(path, "unexpected characters after URL host"));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(path, "invalid URL port"));
    }
    let port = digits
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| invalid(path, "URL port must be in 1..=65535"))?;
    Ok(Some(port))
}

fn parse_remote_headers(object: &mut JsonObject) -> Result<RedactedHeaders, ConfigError> {
    let path = object.field_path("headers");
    let Some(headers) = object.take_exact("headers") else {
        return Ok(RedactedHeaders::default());
    };
    let Value::Object(headers) = headers else {
        return Err(wrong_type(path, "object of HTTP headers"));
    };
    let mut result = BTreeMap::new();
    let mut total = 0usize;
    for (name, value) in headers {
        let field = field_path(&path, &name);
        if name.is_empty() || !name.bytes().all(crate::ws::is_token) {
            return Err(invalid(field, "expected an HTTP header token"));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "if-none-match"
                | "if-modified-since"
        ) {
            return Err(invalid(
                field,
                "remote headers must not set Host, framing, hop-by-hop, or conditional headers",
            ));
        }
        if result.contains_key(&lower) {
            return Err(invalid(
                field,
                "HTTP header names must be unique ignoring ASCII case",
            ));
        }
        let values = match value {
            Value::String(v) => vec![Value::String(v)],
            Value::Array(arr) if !arr.is_empty() => arr,
            _ => return Err(wrong_type(field, "string or non-empty string array")),
        };
        let mut parsed = Vec::with_capacity(values.len().min(64));
        for entry in values {
            let Value::String(text) = entry else {
                return Err(wrong_type(&field, "string header value"));
            };
            if text.starts_with([' ', '\t'])
                || text.ends_with([' ', '\t'])
                || text
                    .bytes()
                    .any(|b| b == 0 || b == b'\r' || b == b'\n' || (b.is_ascii_control() && b != b'\t'))
            {
                return Err(invalid(&field, "invalid HTTP header value"));
            }
            total = total.saturating_add(lower.len() + text.len() + 32);
            if total > MAX_REMOTE_HEADER_BYTES {
                return Err(invalid(&path, "remote custom headers exceed 16 KiB"));
            }
            parsed.push(text);
        }
        result.insert(lower, parsed.into_boxed_slice());
    }
    Ok(RedactedHeaders { headers: result })
}

/// Policy flags controlling client TLS parsing for remote rule-sets, Hysteria 2, and TUIC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::native) struct ClientTlsPolicyFlags(u8);

impl ClientTlsPolicyFlags {
    pub(in crate::native) const QUIC_CARRIER: u8 = 1 << 0;
    pub(in crate::native) const ALLOW_DISABLE_SNI: u8 = 1 << 1;
    pub(in crate::native) const FAIL_CLOSED_NON_RUSTLS: u8 = 1 << 2;
    pub(in crate::native) const ALLOW_DEFERRED_SNI_FOR_ECH: u8 = 1 << 3;
    pub(in crate::native) const ALLOW_ECH: u8 = 1 << 4;
    pub(in crate::native) const HAS_DETOUR: u8 = 1 << 5;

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

    pub(in crate::native) const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

impl Default for ClientTlsPolicyFlags {
    fn default() -> Self {
        Self(Self::ALLOW_DEFERRED_SNI_FOR_ECH | Self::ALLOW_ECH)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::native) struct ClientTlsParseOptions<'a> {
    pub(in crate::native) locked_alpn: Option<&'a [&'a str]>,
    pub(in crate::native) default_alpn: Option<&'a [&'a str]>,
    pub(in crate::native) default_server_name: Option<&'a str>,
    pub(in crate::native) default_fingerprint: Option<BrowserFingerprint>,
    pub(in crate::native) flags: ClientTlsPolicyFlags,
}

pub(in crate::native) struct ParsedClientTls {
    pub(in crate::native) tls: NativeRemoteTlsPlan,
    pub(in crate::native) disable_sni: bool,
}

fn parse_remote_tls(
    settings: JsonObject,
    certificates: &mut Certificates<'_>,
    directory: Option<&Path>,
    has_detour: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeRemoteTlsPlan, ConfigError> {
    Ok(parse_client_tls_with_options(
        settings,
        certificates,
        directory,
        None,
        ClientTlsParseOptions {
            flags: ClientTlsPolicyFlags::default()
                .with(ClientTlsPolicyFlags::HAS_DETOUR, has_detour),
            ..ClientTlsParseOptions::default()
        },
        warnings,
    )?
    .tls)
}

#[allow(
    clippy::too_many_lines,
    reason = "shared client TLS parser validates verification, fingerprint, TLS version/cipher overrides, ALPN, ECH, kTLS, and key log in one pass"
)]
pub(in crate::native) fn parse_client_tls_with_options(
    mut settings: JsonObject,
    certificates: &mut Certificates<'_>,
    directory: Option<&Path>,
    dns: Option<&mut DnsReferences>,
    parse_opts: ClientTlsParseOptions<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedClientTls, ConfigError> {
    let quic_carrier = parse_opts.flags.has(ClientTlsPolicyFlags::QUIC_CARRIER);
    let allow_disable_sni = parse_opts
        .flags
        .has(ClientTlsPolicyFlags::ALLOW_DISABLE_SNI);
    let fail_closed_non_rustls = parse_opts
        .flags
        .has(ClientTlsPolicyFlags::FAIL_CLOSED_NON_RUSTLS);
    let allow_deferred_sni_for_ech = parse_opts
        .flags
        .has(ClientTlsPolicyFlags::ALLOW_DEFERRED_SNI_FOR_ECH);
    let allow_ech = parse_opts.flags.has(ClientTlsPolicyFlags::ALLOW_ECH);
    let has_detour = parse_opts.flags.has(ClientTlsPolicyFlags::HAS_DETOUR);
    let ver = parse_client_verification_fields(
        &mut settings,
        certificates,
        &super::super::security::ClientVerificationOptions {
            directory_override: directory,
            default_server_name: parse_opts.default_server_name,
            fallback_verify_address: parse_opts.default_server_name,
            allow_disable_sni,
            insecure_warning_message: None,
        },
        warnings,
    )?;
    let inherited_fp = if quic_carrier {
        parse_opts
            .default_fingerprint
            .filter(|fp| *fp == BrowserFingerprint::Chrome133)
    } else {
        parse_opts.default_fingerprint
    };
    let fp_path = settings.field_path("fingerprint");
    let explicit_fp = optional_string(&mut settings, "fingerprint")?;
    let fingerprint_inherited = explicit_fp.is_none() && inherited_fp.is_some();
    let fingerprint = match explicit_fp {
        Some(value) => parse_native_browser_fingerprint(&value, fp_path.clone())?,
        None => inherited_fp,
    };
    if quic_carrier {
        if fingerprint.is_some_and(|fp| fp != BrowserFingerprint::Chrome133) {
            return Err(invalid(
                &fp_path,
                "QUIC/H3 only supports \"rustls\" or Chrome QUIC Parrot (\"chrome\")",
            ));
        }
    } else if fail_closed_non_rustls && fingerprint.is_some() {
        return Err(invalid(
            &fp_path,
            "non-rustls TLS/QUIC fingerprint parrot is not supported by this rustls+quinn backend",
        ));
    }
    let mut overrides = parse_client_hello_overrides(&mut settings)?;
    let min_ver = optional_string(&mut settings, "minVersion")?;
    let min_ver_explicit = min_ver.is_some();
    let max_ver_path = settings.field_path("maxVersion");
    let max_ver = optional_string(&mut settings, "maxVersion")?;
    let mut versions = match (
        min_ver.as_deref().unwrap_or("1.2"),
        max_ver.as_deref().unwrap_or("1.3"),
    ) {
        ("1.2", "1.2") => {
            if quic_carrier {
                return Err(invalid(max_ver_path, "QUIC requires TLS maxVersion >= \"1.3\""));
            }
            TlsVersions::Tls12
        }
        ("1.3", "1.3") => TlsVersions::Tls13,
        ("1.2", "1.3") => TlsVersions::Tls12And13,
        (min, _) if !matches!(min, "1.2" | "1.3") => {
            return Err(invalid(
                settings.field_path("minVersion"),
                "supported TLS versions are 1.2 and 1.3",
            ));
        }
        _ => {
            return Err(invalid(
                max_ver_path,
                "invalid TLS maximum version",
            ));
        }
    };
    validate_and_finalize_client_hello_overrides(
        &mut versions,
        min_ver_explicit,
        &mut overrides,
        warnings,
    )?;
    if quic_carrier {
        if overrides.tls12_cipher_suites.is_some() && versions != TlsVersions::Tls13 {
            warnings.push(ConfigWarning {
                path: overrides.suites_path.clone(),
                message: "cipherSuites only applies to TLS 1.2 and has no effect when effective minVersion is 1.3".into(),
            });
        }
        versions = TlsVersions::Tls13;
    }
    if let Some(fp) = fingerprint {
        validate_and_warn_fingerprint_override(fp, versions, &overrides, &fp_path, warnings)?;
    }
    let session_tickets = optional_bool(&mut settings, "sessionTickets")?.unwrap_or(true);
    let alpn_path = settings.field_path("alpn");
    let raw_alpn = settings.take_exact("alpn");
    let explicit_alpn_provided = raw_alpn.is_some();
    let alpn = if let Some(val) = raw_alpn {
        let items = match val {
            Value::Array(items) if items.len() <= 16 => items,
            Value::Array(_) => {
                return Err(invalid(&alpn_path, "ALPN list cannot contain more than 16 tokens"));
            }
            _ => return Err(wrong_type(&alpn_path, "array")),
        };
        let mut seen = HashSet::with_capacity(items.len());
        let mut out = Vec::with_capacity(items.len());
        for (idx, entry) in items.into_iter().enumerate() {
            let ep = format!("{alpn_path}[{idx}]");
            let Value::String(token) = entry else {
                return Err(wrong_type(ep, "string"));
            };
            if token.is_empty()
                || token.len() > 255
                || token.bytes().any(|b| b <= b' ' || b == 0x7f)
                || !seen.insert(token.clone())
            {
                return Err(invalid(ep, "invalid or duplicate ALPN protocol token"));
            }
            out.push(token.into_boxed_str());
        }
        let list = out.into_boxed_slice();
        if let Some(locked) = parse_opts.locked_alpn {
            let matches_locked = list.len() == locked.len()
                && list.iter().zip(locked).all(|(a, b)| a.as_ref() == *b);
            if !matches_locked {
                return Err(invalid(&alpn_path, "ALPN does not match required protocol"));
            }
        }
        Some(list)
    } else {
        parse_opts.default_alpn.map(|default_tokens| {
            default_tokens
                .iter()
                .map(|s| (*s).into())
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice()
        })
    };
    warn_browser_alpn_deviation(
        fingerprint,
        explicit_alpn_provided,
        alpn.as_deref().unwrap_or(&[]),
        &alpn_path,
        warnings,
    );

    let ech = if allow_ech {
        take_object(&mut settings, "ech")?
            .map(|obj| {
                let effective_sni = if ver.disable_sni {
                    None
                } else {
                    ver.server_name.as_deref()
                };
                parse_client_ech(
                    obj,
                    ClientEchContext {
                        directory,
                        effective_sni,
                        fingerprint,
                        dns,
                        flags: ClientEchFlags::empty()
                            .with(
                                ClientEchFlags::ALLOW_DEFERRED_SNI,
                                allow_deferred_sni_for_ech,
                            )
                            .with(ClientEchFlags::QUIC_CARRIER, quic_carrier)
                            .with(
                                ClientEchFlags::SUPPORTS_TLS13_MAX,
                                versions != TlsVersions::Tls12,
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
            .flatten()
    } else {
        None
    };
    if quic_carrier
        && let Some(ref ech_plan) = ech
        && matches!(ech_plan.outer_alpn, ClientEchOuterAlpn::DefaultCarrier)
        && alpn.as_deref().is_none_or(<[_]>::is_empty)
    {
        return Err(invalid(
            format!("{}.ech.outerAlpn", settings.path()),
            "QUIC ECH with empty alpn [] requires a non-empty ech.outerAlpn",
        ));
    }

    let ktls = parse_ktls(
        &mut settings,
        has_detour,
        quic_carrier,
        warnings,
    )?;
    let key_log_file = parse_key_log_file(&mut settings, directory, warnings)?;
    settings.finish()?;
    Ok(ParsedClientTls {
        tls: NativeRemoteTlsPlan {
            fingerprint,
            disable_pq_key_exchange: overrides.disable_pq_key_exchange,
            key_exchange_groups: overrides.key_exchange_groups,
            tls12_cipher_suites: overrides.tls12_cipher_suites,
            versions,
            session_tickets,
            alpn,
            server_name: ver.server_name,
            verify_server_names: ver.verify_server_names,
            trust: ver.trust,
            trust_auto_reload: ver.trust_auto_reload,
            client_cert: ver.client_cert,
            insecure: ver.insecure,
            ech,
            ktls,
            key_log_file,
        },
        disable_sni: ver.disable_sni,
    })
}

pub(in crate::native) fn resolve_rule_path(
    text: &str,
    error_path: &str,
    directory: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    if text.is_empty() || text.contains('\0') {
        return Err(invalid(error_path, "expected a non-empty rule set path"));
    }
    let path = Path::new(text);
    let joined = if path.is_absolute() {
        path.to_owned()
    } else {
        directory
            .ok_or_else(|| {
                invalid(
                    error_path,
                    "relative rule set path requires a configuration directory",
                )
            })?
            .join(path)
    };
    if !joined
        .to_str()
        .is_some_and(crate::tls::supported_material_path)
    {
        return Err(invalid(error_path, "expected a local rule set file path"));
    }
    Ok(normalize_lexical_path(&joined))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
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
    // Canonicalize parent directory if it exists to catch symlinked parent collisions cleanly.
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    normalized
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
}

#[allow(
    clippy::too_many_lines,
    reason = "deterministic fetch-identity encoder hashes URL, headers, TLS policy, trust tree, client cert, and ECH config"
)]
pub(super) fn append_fetch_identity(
    entry: &StagedRemoteEntry,
    general_trust: &crate::NativeTrustPlan,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(b"WENEED-REMOTE-FETCH-ID-V1\0");
    push_str(out, &entry.canonical_url);
    push_len(out, entry.headers.headers.len());
    for (k, vals) in &entry.headers.headers {
        push_str(out, k);
        push_len(out, vals.len());
        for v in vals {
            push_str(out, v);
        }
    }
    if entry.headers.headers.contains_key("user-agent") {
        out.push(0);
    } else {
        out.push(1);
        push_str(out, &entry.default_user_agent);
    }
    match &entry.tls {
        None => {
            out.push(0);
            if entry.origin.https {
                out.push(1);
                general_trust.encode_identity(out);
            } else {
                out.push(0);
            }
        }
        Some(tls) => {
            out.push(1);
            out.push(u8::from(tls.insecure));
            out.push(u8::from(tls.disable_pq_key_exchange));
            out.push(u8::from(tls.trust_auto_reload));
            out.push(u8::from(tls.session_tickets));
            out.push(match tls.versions {
                TlsVersions::Tls12 => 12,
                TlsVersions::Tls13 => 13,
                TlsVersions::Tls12And13 => 23,
            });
            push_opt_str(out, tls.fingerprint.map(native_fingerprint_name));
            match &tls.key_exchange_groups {
                None => out.push(0),
                Some(groups) => {
                    out.push(1);
                    push_len(out, groups.len());
                    for g in groups {
                        out.extend_from_slice(&g.wire_code().to_be_bytes());
                    }
                }
            }
            match &tls.tls12_cipher_suites {
                None => out.push(0),
                Some(suites) => {
                    out.push(1);
                    push_len(out, suites.len());
                    for s in suites {
                        out.extend_from_slice(&s.wire_code().to_be_bytes());
                    }
                }
            }
            match &tls.alpn {
                None => out.push(0),
                Some(alpn) => {
                    out.push(1);
                    push_len(out, alpn.len());
                    for proto in alpn {
                        push_str(out, proto);
                    }
                }
            }
            push_opt_str(out, tls.server_name.as_deref());
            match &tls.verify_server_names {
                None => out.push(0),
                Some(names) => {
                    out.push(1);
                    push_len(out, names.len());
                    for n in names {
                        push_str(out, n);
                    }
                }
            }
            match &tls.trust {
                None => {
                    out.push(0);
                    if tls.insecure {
                        out.push(0);
                    } else {
                        out.push(1);
                        general_trust.encode_identity(out);
                    }
                }
                Some(expr) => {
                    out.push(1);
                    expr.encode_identity_with_general_trust(Some(general_trust), out);
                }
            }
            match &tls.client_cert {
                None => out.push(0),
                Some(cert) => {
                    out.push(1);
                    encode_tls_material_identity(cert.certificate(), out);
                    encode_tls_material_identity(cert.key(), out);
                }
            }
            match &tls.ech {
                None => out.push(0),
                Some(ech) => {
                    out.push(1);
                    out.push(u8::from(ech.allow_no_record_fallback));
                    match &ech.outer_alpn {
                        ClientEchOuterAlpn::DefaultCarrier => out.push(0),
                        ClientEchOuterAlpn::Omit => out.push(1),
                        ClientEchOuterAlpn::Explicit(tokens) => {
                            out.push(2);
                            push_len(out, tokens.len());
                            for t in tokens {
                                push_str(out, t);
                            }
                        }
                    }
                    match &ech.source {
                        ClientEchSource::StaticInline { config_list, .. } => {
                            out.push(1);
                            push_bytes(out, config_list);
                        }
                        ClientEchSource::StaticFile { path, initial_config_list, auto_reload, .. } => {
                            out.push(2);
                            out.push(u8::from(*auto_reload));
                            push_str(out, &path.to_string_lossy());
                            if let Ok(bytes) = std::fs::read(path) {
                                push_bytes(out, &bytes);
                            } else {
                                push_bytes(out, initial_config_list);
                            }
                        }
                        ClientEchSource::DynamicDns { query_server_name, domain_resolver_tag, .. } => {
                            out.push(3);
                            push_str(out, query_server_name);
                            push_opt_str(out, domain_resolver_tag.as_deref());
                            if let Some(digest) = &entry.ech_domain_resolver_digest {
                                out.push(1);
                                push_bytes(out, digest);
                            } else {
                                out.push(0);
                            }
                        }
                    }
                }
            }
            out.push(u8::from(tls.ktls.tx));
            out.push(u8::from(tls.ktls.rx));
            push_opt_str(out, tls.key_log_file.as_deref());
        }
    }
    match (&entry.detour_tag, &entry.detour_digest) {
        (Some((tag, _)), Some(digest)) => {
            out.push(1);
            push_str(out, tag);
            push_bytes(out, digest);
        }
        _ => out.push(0),
    }
    match (&entry.domain_resolver_tag, &entry.domain_resolver_digest) {
        (Some((tag, _)), Some(digest)) => {
            out.push(1);
            push_str(out, tag);
            push_bytes(out, digest);
        }
        _ => out.push(0),
    }
}

fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            push_str(out, s);
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(in crate::native) fn canonical_json_bytes(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0),
        Value::Bool(b) => out.push(if *b { 2 } else { 1 }),
        Value::Number(n) => {
            out.push(3);
            push_str(out, &n.to_string());
        }
        Value::String(s) => {
            out.push(4);
            push_str(out, s);
        }
        Value::Array(arr) => {
            out.push(5);
            out.extend_from_slice(&(arr.len() as u64).to_be_bytes());
            for item in arr {
                canonical_json_bytes(item, out);
            }
        }
        Value::Object(map) => {
            out.push(6);
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            out.extend_from_slice(&(entries.len() as u64).to_be_bytes());
            for (k, v) in entries {
                push_str(out, k);
                canonical_json_bytes(v, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::parse_native_config_json;

    #[test]
    fn client_tls_alpn_rejects_empty_overlong_and_too_many_tokens() {
        let uuid = "11111111-1111-4111-8111-111111111111";
        let too_long = "a".repeat(256);
        let max_len = "a".repeat(255);
        let seventeen: Vec<String> = (0..17).map(|i| format!("p{i}")).collect();
        let sixteen: Vec<String> = (0..16).map(|i| format!("p{i}")).collect();

        for (alpn, needle) in [
            (serde_json::json!([""]), "invalid or duplicate ALPN"),
            (serde_json::json!([too_long]), "invalid or duplicate ALPN"),
            (serde_json::json!(seventeen), "more than 16"),
        ] {
            let cfg = serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
                "outbound": [{
                    "tag": "o", "protocol": "tuic",
                    "server": {"address": "127.0.0.1", "port": 14435},
                    "security": {"type": "tls", "settings": {"insecure": true, "alpn": alpn}},
                    "settings": {"uuid": uuid}
                }],
                "route": {"final": "o"}
            });
            let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
            assert!(err.to_string().contains(needle), "err={err} needle={needle}");
        }

        // Boundary positive tests: 255-byte token and 16 tokens must succeed.
        for alpn in [serde_json::json!([max_len]), serde_json::json!(sixteen)] {
            let cfg = serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
                "outbound": [{
                    "tag": "o", "protocol": "tuic",
                    "server": {"address": "127.0.0.1", "port": 14435},
                    "security": {"type": "tls", "settings": {"insecure": true, "alpn": alpn}},
                    "settings": {"uuid": uuid}
                }],
                "route": {"final": "o"}
            });
            parse_native_config_json(&cfg.to_string()).expect("boundary valid ALPN must pass");
        }
    }
}
