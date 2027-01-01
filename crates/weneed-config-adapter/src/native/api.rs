// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, OutboundHandlerPlan, RawTlsServerPlan, RemoteOrigin,
    StreamNetwork,
};

use super::certificates::Certificates;
use super::dns::NativeDnsPlan;
use super::rules::remote::parse_remote_url;
use super::rules::source_path::storage_name;
use super::security::{hostname, server_entries, tls_options};
use super::tun::TunHostPlatform;
use super::{
    integer, invalid, optional_bool, optional_string, required, required_string,
    take_object, wrong_type,
};


mod requests;

pub use requests::{
    ApiInboundAuthModeRequest, ApiNullableUpdate, ApiReloadRequest, ApiUserCreateRequest,
    ApiUserDeleteRequest, ApiUserKickRequest, ApiUserPatchRequest, parse_api_group_select_request,
    parse_api_inbound_auth_mode_request, parse_api_mode_request, parse_api_reload_request,
    parse_api_user_create_request, parse_api_user_delete_request, parse_api_user_kick_request,
    parse_api_user_patch_request, parse_api_ws_ticket_request, parse_clash_configs_patch_request,
    parse_clash_proxy_select_request,
};

const DEFAULT_UI_TIMEOUT_SECS: u64 = 30;
const DEFAULT_UI_MAX_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const MIN_RECOMMENDED_SECRET_LEN: usize = 16;

/// Redacted management API shared secret (visible ASCII `0x21..=0x7E`).
#[derive(Clone, Eq, PartialEq)]
pub struct ApiSecret(Zeroizing<String>);

impl ApiSecret {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for ApiSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Supported management API protocol families for `general.api.protocols`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NativeApiProtocol {
    WeneedHttp,
    ClashCompat,
    Grpc,
    Prometheus,
}

impl NativeApiProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WeneedHttp => "weneedHttp",
            Self::ClashCompat => "clashCompat",
            Self::Grpc => "grpc",
            Self::Prometheus => "prometheus",
        }
    }

    #[must_use]
    pub const fn is_http_family(self) -> bool {
        matches!(self, Self::WeneedHttp | Self::ClashCompat | Self::Prometheus)
    }

    #[must_use]
    pub const fn is_browser_panel_family(self) -> bool {
        matches!(self, Self::WeneedHttp | Self::ClashCompat)
    }
}

/// Browser CORS & Private Network Access policy for `general.api.cors`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeApiCorsPlan {
    pub allow_origins: Box<[String]>,
    pub allow_private_network: bool,
}

impl NativeApiCorsPlan {
    #[must_use]
    pub fn allows_wildcard(&self) -> bool {
        self.allow_origins.iter().any(|origin| origin == "*")
    }

    #[must_use]
    pub fn allows_explicit_origin(&self, normalized_origin: &str) -> bool {
        self.allow_origins
            .iter()
            .any(|origin| origin != "*" && origin == normalized_origin)
    }

    #[must_use]
    pub fn allows_origin(&self, normalized_origin: &str) -> bool {
        self.allow_origins
            .iter()
            .any(|origin| origin == "*" || origin == normalized_origin)
    }
}

/// Static Web UI hosting & optional auto-download configuration (`general.api.ui`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeApiUiPlan {
    pub dir: PathBuf,
    pub download_url: Option<Box<str>>,
    pub download_origin: Option<RemoteOrigin>,
    pub allow_insecure_http: bool,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub domain_resolver: Option<DnsResolverId>,
    pub timeout_secs: u64,
    pub max_size_bytes: u64,
}

/// Physical endpoint carrier for a `general.api.listen` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeApiListenEndpoint {
    Tcp {
        address: SocketAddr,
        /// Per-connection policy, independent of proxy listener and dial defaults.
        tcp_no_delay: bool,
        tls: Option<Box<RawTlsServerPlan>>,
        reject_unknown_sni: bool,
        is_strong_client_auth: bool,
        allow_insecure_plaintext: bool,
        routing_mark: u32,
        routing_table: Option<i32>,
    },
    Unix {
        path: Box<str>,
        mode: Option<u32>,
        is_abstract: bool,
    },
    Pipe {
        pipe_name: Box<str>,
        device_path: Box<str>,
    },
}

/// Validated listener definition within `general.api.listen`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeApiListenPlan {
    pub protocols: Box<[NativeApiProtocol]>,
    pub read_only: bool,
    pub endpoint: NativeApiListenEndpoint,
}

impl NativeApiListenPlan {
    #[must_use]
    pub fn has_protocol(&self, protocol: NativeApiProtocol) -> bool {
        self.protocols.contains(&protocol)
    }

    #[must_use]
    pub fn has_http_family(&self) -> bool {
        self.protocols.iter().copied().any(NativeApiProtocol::is_http_family)
    }
}

/// Complete typed management plane plan compiled from `general.api`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeApiPlan {
    pub enabled: bool,
    pub secret: Option<ApiSecret>,
    pub protocols: Box<[NativeApiProtocol]>,
    pub read_only: bool,
    pub cors: NativeApiCorsPlan,
    pub ui: Option<NativeApiUiPlan>,
    pub listeners: Box<[NativeApiListenPlan]>,
}

pub(super) struct PendingApi {
    enabled: bool,
    secret: Option<ApiSecret>,
    default_protocols: Box<[NativeApiProtocol]>,
    default_read_only: bool,
    cors_explicit: bool,
    cors: NativeApiCorsPlan,
    ui: Option<PendingUi>,
    listeners: Vec<PendingListener>,
    api_path: String,
}

impl Default for PendingApi {
    fn default() -> Self {
        Self {
            enabled: false,
            secret: None,
            default_protocols: Box::new([NativeApiProtocol::WeneedHttp]),
            default_read_only: false,
            cors_explicit: false,
            cors: NativeApiCorsPlan::default(),
            ui: None,
            listeners: Vec::new(),
            api_path: "$.general.api".to_owned(),
        }
    }
}

struct PendingUi {
    dir: PathBuf,
    download_url: Option<Box<str>>,
    download_origin: Option<RemoteOrigin>,
    allow_insecure_http: bool,
    detour: Option<(String, String)>,
    domain_resolver: Option<(String, String)>,
    timeout_secs: u64,
    max_size_bytes: u64,
}

enum PendingEndpoint {
    Tcp {
        address: SocketAddr,
        tcp_no_delay: bool,
        path: String,
        tls: Option<JsonObject>,
        allow_insecure_plaintext: bool,
        allow_insecure_plaintext_path: Option<String>,
        routing_mark: u32,
        routing_table: Option<i32>,
    },
    Unix {
        path_value: Box<str>,
        error_path: String,
        mode: Option<u32>,
        is_abstract: bool,
    },
    Pipe {
        pipe_name: Box<str>,
        device_path: Box<str>,
        error_path: String,
    },
}

struct PendingListener {
    protocols: Box<[NativeApiProtocol]>,
    read_only: bool,
    endpoint: PendingEndpoint,
}

impl PendingApi {
    pub(super) const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn can_refresh_rule_sets(&self) -> bool {
        self.enabled && self.listeners.iter().any(|listener| {
            !listener.read_only && listener.protocols.iter().any(|protocol| {
                matches!(protocol, NativeApiProtocol::WeneedHttp | NativeApiProtocol::Grpc)
            })
        })
    }

    pub(super) fn unix_socket_keys(&self) -> Vec<Vec<u8>> {
        self.listeners
            .iter()
            .filter_map(|listener| match &listener.endpoint {
                PendingEndpoint::Unix {
                    path_value,
                    is_abstract,
                    ..
                } => Some(canonical_unix_socket_key(path_value, *is_abstract)),
                _ => None,
            })
            .collect()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "API plan finalization links UI download DNS/detour, TLS listeners, dual-stack socket collision checks, and security warnings together"
    )]
    pub(super) fn finish_with_tcp_listeners(
        self,
        certificates: &mut Certificates<'_>,
        inbound_tcp_listeners: &[(SocketAddr, bool)],
        dns_plan: &NativeDnsPlan,
        outbounds: &[OutboundHandlerPlan],
        dns_references: &mut super::dns::DnsReferences,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<NativeApiPlan, ConfigError> {
        if !self.enabled {
            return Ok(NativeApiPlan::default());
        }
        let ui = self
            .ui
            .map(|pending| {
                let domain_resolver = pending
                    .domain_resolver
                    .map(|(tag, path)| {
                        let id = dns_references.link(&tag, &path)?;
                        let _ = dns_plan.resolver(id.index());
                        Ok::<_, ConfigError>(id)
                    })
                    .transpose()?;
                let detour_pair = pending
                    .detour
                    .map(|(tag, path)| {
                        let Some(idx) = outbounds.iter().position(|o| o.tag() == tag) else {
                            return Err(invalid(&path, "API UI download detour outbound does not exist"));
                        };
                        if !super::group::outbound_supports_tcp(idx, outbounds) {
                            return Err(invalid(
                                &path,
                                "API UI download detour outbound does not support TCP",
                            ));
                        }
                        Ok((tag.into_boxed_str(), idx))
                    })
                    .transpose()?;
                let (detour, detour_index) = match detour_pair {
                    Some((tag, idx)) => (Some(tag), Some(idx)),
                    None => (None, None),
                };
                Ok::<_, ConfigError>(NativeApiUiPlan {
                    dir: pending.dir,
                    download_url: pending.download_url,
                    download_origin: pending.download_origin,
                    allow_insecure_http: pending.allow_insecure_http,
                    detour,
                    detour_index,
                    domain_resolver,
                    timeout_secs: pending.timeout_secs,
                    max_size_bytes: pending.max_size_bytes,
                })
            })
            .transpose()?;

        let has_secret = self.secret.is_some();
        let cors_has_star = self.cors.allows_wildcard();
        let mut seen_tcp: Vec<(SocketAddr, String)> = Vec::new();
        let mut seen_unix: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_pipe: HashSet<String> = HashSet::new();
        let mut compiled = Vec::with_capacity(self.listeners.len());

        for listener in self.listeners {
            let protocols = listener.protocols;
            let read_only = listener.read_only;
            let is_http = protocols.iter().copied().any(NativeApiProtocol::is_http_family);

            let endpoint = match listener.endpoint {
                PendingEndpoint::Tcp {
                    address,
                    tcp_no_delay,
                    path,
                    tls,
                    allow_insecure_plaintext,
                    allow_insecure_plaintext_path,
                    routing_mark,
                    routing_table,
                } => {
                    for &(existing, existing_dual_stack) in inbound_tcp_listeners {
                        if tcp_addrs_collide_dual_stack(existing, existing_dual_stack, address, true) {
                            return Err(invalid(
                                &path,
                                "API TCP listener collides with an inbound TCP listener",
                            ));
                        }
                    }
                    for (existing, _) in &seen_tcp {
                        if tcp_addrs_collide(*existing, address) {
                            return Err(invalid(
                                &path,
                                "duplicate or overlapping API TCP listener address",
                            ));
                        }
                    }
                    seen_tcp.push((address, path.clone()));

                    let (compiled_tls, reject_unknown_sni, is_strong_client_auth) = match tls {
                        Some(tls_obj) => {
                            let (plan, reject_unknown) =
                                parse_api_tls(tls_obj, certificates, &protocols, warnings)?;
                            let strong = plan
                                .client_auth()
                                .is_some_and(|ca| ca.required && ca.trust.is_some());
                            (Some(Box::new(plan)), reject_unknown, strong)
                        }
                        None => (None, false, false),
                    };

                    let has_strong_auth = has_secret || is_strong_client_auth;
                    let is_loopback = address.ip().is_loopback();
                    if !read_only && !has_strong_auth {
                        return Err(invalid(
                            &path,
                            "writable TCP management listener requires api.secret or strong mTLS clientAuth",
                        ));
                    }
                    if !is_loopback && !has_strong_auth {
                        return Err(invalid(
                            &path,
                            "non-loopback TCP management listener requires api.secret or strong mTLS clientAuth",
                        ));
                    }
                    if !is_loopback && compiled_tls.is_none() {
                        if !allow_insecure_plaintext || !has_secret {
                            return Err(invalid(
                                &path,
                                "non-loopback plaintext TCP management listener requires tls or allowInsecurePlaintext: true with api.secret",
                            ));
                        }
                        warnings.push(ConfigWarning {
                            path: allow_insecure_plaintext_path.unwrap_or_else(|| path.clone()),
                            message: "high severity: non-loopback plaintext TCP management listener exposes secret without TLS".into(),
                        });
                    } else if allow_insecure_plaintext {
                        warnings.push(ConfigWarning {
                            path: allow_insecure_plaintext_path.unwrap_or_else(|| path.clone()),
                            message: "allowInsecurePlaintext is ignored on loopback or TLS management listeners".into(),
                        });
                    }
                    if is_http && cors_has_star && !has_strong_auth {
                        return Err(invalid(
                            &path,
                            "wildcard '*' in cors.allowOrigins requires api.secret or strong mTLS clientAuth",
                        ));
                    }
                    if is_http && !read_only && !has_secret && is_strong_client_auth && cors_has_star
                    {
                        return Err(invalid(
                            &path,
                            "mTLS-only writable HTTP management listener cannot use wildcard '*' in cors.allowOrigins (specify exact origin, leave empty, or configure api.secret)",
                        ));
                    }

                    NativeApiListenEndpoint::Tcp {
                        address,
                        tcp_no_delay,
                        tls: compiled_tls,
                        reject_unknown_sni,
                        is_strong_client_auth,
                        allow_insecure_plaintext,
                        routing_mark,
                        routing_table,
                    }
                }
                PendingEndpoint::Unix {
                    path_value,
                    error_path,
                    mode,
                    is_abstract,
                } => {
                    let canonical_key = canonical_unix_socket_key(&path_value, is_abstract);
                    if !seen_unix.insert(canonical_key) {
                        return Err(invalid(&error_path, "duplicate API unixPath listener"));
                    }
                    if is_abstract && !read_only && !has_secret {
                        return Err(invalid(
                            &error_path,
                            "writable abstract Unix management socket requires api.secret",
                        ));
                    }
                    if is_http && cors_has_star && !has_secret {
                        return Err(invalid(
                            &error_path,
                            "wildcard '*' in cors.allowOrigins requires api.secret on Unix socket listeners",
                        ));
                    }
                    NativeApiListenEndpoint::Unix {
                        path: path_value,
                        mode,
                        is_abstract,
                    }
                }
                PendingEndpoint::Pipe {
                    pipe_name,
                    device_path,
                    error_path,
                } => {
                    if !seen_pipe.insert(pipe_name.to_ascii_lowercase()) {
                        return Err(invalid(&error_path, "duplicate API pipeName listener"));
                    }
                    if is_http && cors_has_star && !has_secret {
                        return Err(invalid(
                            &error_path,
                            "wildcard '*' in cors.allowOrigins requires api.secret on named pipe listeners",
                        ));
                    }
                    NativeApiListenEndpoint::Pipe {
                        pipe_name,
                        device_path,
                    }
                }
            };

            compiled.push(NativeApiListenPlan {
                protocols,
                read_only,
                endpoint,
            });
        }

        if (self.cors_explicit || ui.is_some())
            && !compiled
                .iter()
                .any(|l| l.protocols.iter().copied().any(NativeApiProtocol::is_browser_panel_family))
        {
            warnings.push(ConfigWarning {
                path: self.api_path,
                message: "cors or ui is configured without any weneedHttp or clashCompat listener".into(),
            });
        }

        Ok(NativeApiPlan {
            enabled: true,
            secret: self.secret,
            protocols: self.default_protocols,
            read_only: self.default_read_only,
            cors: self.cors,
            ui,
            listeners: compiled.into_boxed_slice(),
        })
    }
}

pub(super) fn parse(
    general: &mut JsonObject,
    directory: Option<&Path>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<PendingApi, ConfigError> {
    let Some(mut obj) = take_object(general, "api")? else {
        return Ok(PendingApi::default());
    };
    let api_path = obj.path().to_owned();
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);

    if !enabled {
        let sibling_present = ["listen", "secret", "protocols", "readOnly", "cors", "ui"]
            .iter()
            .fold(false, |present, key| present | obj.take_exact(key).is_some());
        if sibling_present {
            warnings.push(ConfigWarning {
                path: api_path,
                message: "general.api is disabled; sibling api settings will be ignored".into(),
            });
        }
        obj.finish()?;
        return Ok(PendingApi::default());
    }

    let secret_path = obj.field_path("secret");
    let secret = parse_secret(optional_string(&mut obj, "secret")?, &secret_path, warnings)?;

    let protocols_path = obj.field_path("protocols");
    let default_protocols = match obj.take_exact("protocols") {
        Some(value) => parse_protocols(value, &protocols_path)?,
        None => Box::new([NativeApiProtocol::WeneedHttp]),
    };

    let default_read_only = optional_bool(&mut obj, "readOnly")?.unwrap_or(false);

    let (cors_explicit, cors) = if let Some(cors_obj) = take_object(&mut obj, "cors")? {
        (true, parse_cors(cors_obj)?)
    } else {
        (false, NativeApiCorsPlan::default())
    };

    let ui = take_object(&mut obj, "ui")?
        .map(|ui_obj| parse_ui(ui_obj, directory, warnings))
        .transpose()?;

    let listen_path = obj.field_path("listen");
    let listen_val = required(&mut obj, "listen")?;
    let listen_items = match listen_val {
        Value::Array(items) => {
            if items.is_empty() {
                return Err(invalid(&listen_path, "general.api.listen requires at least one endpoint"));
            }
            items
                .into_iter()
                .enumerate()
                .map(|(i, item)| JsonObject::from_value(item, format!("{listen_path}[{i}]")))
                .collect::<Result<Vec<_>, _>>()?
        }
        other => vec![JsonObject::from_value(other, listen_path)?],
    };

    let mut listeners = Vec::with_capacity(listen_items.len());
    for item in listen_items {
        listeners.push(parse_listener(
            item,
            &default_protocols,
            default_read_only,
            tun_platform,
            warnings,
        )?);
    }

    obj.finish()?;
    Ok(PendingApi {
        enabled: true,
        secret,
        default_protocols,
        default_read_only,
        cors_explicit,
        cors,
        ui,
        listeners,
        api_path,
    })
}

fn parse_secret(
    raw: Option<String>,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<ApiSecret>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let secret = Zeroizing::new(raw);
    if secret.is_empty() {
        return Ok(None);
    }
    if !secret.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(invalid(
            path,
            "general.api.secret must contain only visible ASCII characters (0x21..=0x7E) without whitespace or control bytes",
        ));
    }
    if secret.len() < MIN_RECOMMENDED_SECRET_LEN {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "high severity: general.api.secret is shorter than 16 characters".into(),
        });
    }
    Ok(Some(ApiSecret(secret)))
}

fn parse_protocols(
    value: Value,
    path: &str,
) -> Result<Box<[NativeApiProtocol]>, ConfigError> {
    let Value::Array(items) = value else {
        return Err(wrong_type(path, "array"));
    };
    if items.is_empty() {
        return Err(invalid(path, "protocols array must be non-empty"));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let Value::String(text) = item else {
            return Err(wrong_type(item_path, "string"));
        };
        let protocol = match text.as_str() {
            "weneedHttp" => NativeApiProtocol::WeneedHttp,
            "clashCompat" => NativeApiProtocol::ClashCompat,
            "grpc" => NativeApiProtocol::Grpc,
            "prometheus" => NativeApiProtocol::Prometheus,
            _ => {
                return Err(invalid(
                    item_path,
                    "supported protocols are weneedHttp, clashCompat, grpc and prometheus",
                ));
            }
        };
        if !seen.insert(protocol) {
            return Err(invalid(item_path, "duplicate API protocol"));
        }
        out.push(protocol);
    }
    Ok(out.into_boxed_slice())
}

fn parse_cors(mut obj: JsonObject) -> Result<NativeApiCorsPlan, ConfigError> {
    let origins_path = obj.field_path("allowOrigins");
    let allow_origins = match obj.take_exact("allowOrigins") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut seen = HashSet::with_capacity(items.len());
            let mut parsed = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{origins_path}[{idx}]");
                let Value::String(raw) = item else {
                    return Err(wrong_type(item_path, "string"));
                };
                let normalized = normalize_cors_origin(&raw, &item_path)?;
                if !seen.insert(normalized.clone()) {
                    return Err(invalid(item_path, "duplicate origin in cors.allowOrigins"));
                }
                parsed.push(normalized);
            }
            parsed
        }
        Some(_) => return Err(wrong_type(origins_path, "array")),
    };
    let allow_private_network = optional_bool(&mut obj, "allowPrivateNetwork")?.unwrap_or(false);
    obj.finish()?;
    Ok(NativeApiCorsPlan {
        allow_origins: allow_origins.into_boxed_slice(),
        allow_private_network,
    })
}

/// Normalizes `"*"` or exact `scheme://host[:port]` Origin strings for CORS validation.
pub(crate) fn normalize_cors_origin(raw: &str, path: &str) -> Result<String, ConfigError> {
    if raw == "*" {
        return Ok("*".to_owned());
    }
    if raw.is_empty()
        || raw.eq_ignore_ascii_case("null")
        || raw.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(invalid(path, "invalid CORS origin"));
    }
    let Some((scheme_raw, rest)) = raw.split_once("://") else {
        return Err(invalid(path, "CORS origin must be '*' or scheme://host[:port]"));
    };
    let scheme = if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return Err(invalid(path, "CORS origin scheme must be http or https"));
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@'])
    {
        return Err(invalid(
            path,
            "CORS origin must not contain path, trailing slash, query, fragment, or userinfo",
        ));
    }
    let host_port = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((ip_text, tail)) = after_open.split_once(']') else {
            return Err(invalid(path, "malformed IPv6 host in CORS origin"));
        };
        let ip = ip_text
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid(path, "invalid IPv6 literal in CORS origin"))?;
        let canonical = ip.to_canonical();
        let host = match canonical {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        if tail.is_empty() {
            host
        } else {
            let port_str = tail
                .strip_prefix(':')
                .ok_or_else(|| invalid(path, "invalid port suffix in CORS origin"))?;
            let port = parse_nonzero_port(port_str, path)?;
            format!("{host}:{port}")
        }
    } else if let Some((host_raw, port_str)) = rest.rsplit_once(':') {
        if rest.matches(':').count() > 1 {
            return Err(invalid(path, "unbracketed IPv6 literal in CORS origin"));
        }
        let host = normalize_origin_host(host_raw, path)?;
        let port = parse_nonzero_port(port_str, path)?;
        format!("{host}:{port}")
    } else {
        normalize_origin_host(rest, path)?
    };
    Ok(format!("{scheme}://{host_port}"))
}

fn normalize_origin_host(host: &str, path: &str) -> Result<String, ConfigError> {
    if host.is_empty() {
        return Err(invalid(path, "empty host in CORS origin"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(match ip.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        });
    }
    hostname(host, path)
}

fn parse_nonzero_port(port_str: &str, path: &str) -> Result<u16, ConfigError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(path, "invalid port in CORS origin"));
    }
    port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| invalid(path, "CORS origin port must be in 1..=65535"))
}

fn parse_ui(
    mut obj: JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<PendingUi, ConfigError> {
    let dir_path = obj.field_path("dir");
    let raw_dir = required_string(&mut obj, "dir")?;
    let dir = storage_name(&raw_dir, &dir_path, directory)?;

    let url_path = obj.field_path("downloadUrl");
    let download_url_raw = optional_string(&mut obj, "downloadUrl")?;
    if download_url_raw.as_ref().is_some_and(String::is_empty) {
        return Err(invalid(&url_path, "ui.downloadUrl must be non-empty when present"));
    }

    let allow_http_path = obj.field_path("allowInsecureHttp");
    let has_allow_http = obj.get_exact("allowInsecureHttp").is_some();
    let allow_http = optional_bool(&mut obj, "allowInsecureHttp")?;

    let detour_path = obj.field_path("detour");
    let detour = optional_string(&mut obj, "detour")?
        .map(|tag| {
            if tag.is_empty() {
                return Err(invalid(&detour_path, "ui.detour must be a non-empty outbound tag"));
            }
            Ok((tag, detour_path))
        })
        .transpose()?;

    let resolver_path = obj.field_path("domainResolver");
    let domain_resolver = optional_string(&mut obj, "domainResolver")?
        .map(|tag| {
            if tag.is_empty() {
                return Err(invalid(
                    &resolver_path,
                    "ui.domainResolver must be a non-empty resolver tag",
                ));
            }
            Ok((tag, resolver_path))
        })
        .transpose()?;

    let timeout_path = obj.field_path("timeoutSecs");
    let has_timeout = obj.get_exact("timeoutSecs").is_some();
    let timeout_secs = match obj.take_exact("timeoutSecs") {
        Some(val) => {
            let secs = integer(&timeout_path, &val)?;
            if secs == 0 {
                return Err(invalid(&timeout_path, "ui.timeoutSecs must be positive"));
            }
            secs
        }
        None => DEFAULT_UI_TIMEOUT_SECS,
    };

    let max_size_path = obj.field_path("maxSizeBytes");
    let has_max_size = obj.get_exact("maxSizeBytes").is_some();
    let max_size_bytes = match obj.take_exact("maxSizeBytes") {
        Some(val) => {
            let size = integer(&max_size_path, &val)?;
            if size == 0 {
                return Err(invalid(&max_size_path, "ui.maxSizeBytes must be positive"));
            }
            size
        }
        None => DEFAULT_UI_MAX_SIZE_BYTES,
    };

    let ui_path = obj.path().to_owned();
    obj.finish()?;

    if let Some(raw_url) = download_url_raw {
        let parsed = parse_remote_url(
            &raw_url,
            &url_path,
            allow_http,
            has_allow_http.then_some(allow_http_path.as_str()),
            warnings,
        )?;
        Ok(PendingUi {
            dir,
            download_url: Some(parsed.canonical.into_boxed_str()),
            download_origin: Some(parsed.origin),
            allow_insecure_http: parsed.allow_insecure_http,
            detour,
            domain_resolver,
            timeout_secs,
            max_size_bytes,
        })
    } else {
        if has_allow_http || detour.is_some() || domain_resolver.is_some() || has_timeout || has_max_size {
            warnings.push(ConfigWarning {
                path: ui_path,
                message: "ui download options are ignored when downloadUrl is omitted".into(),
            });
        }
        Ok(PendingUi {
            dir,
            download_url: None,
            download_origin: None,
            allow_insecure_http: false,
            detour: None,
            domain_resolver: None,
            timeout_secs: DEFAULT_UI_TIMEOUT_SECS,
            max_size_bytes: DEFAULT_UI_MAX_SIZE_BYTES,
        })
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "API listener parser validates mutually exclusive TCP/Unix fields, plaintext guardrails, and platform constraints"
)]
fn parse_listener(
    mut obj: JsonObject,
    default_protocols: &[NativeApiProtocol],
    default_read_only: bool,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<PendingListener, ConfigError> {
    let protocols = match obj.take_exact("protocols") {
        Some(val) => parse_protocols(val, &obj.field_path("protocols"))?,
        None => default_protocols.to_vec().into_boxed_slice(),
    };
    let read_only = optional_bool(&mut obj, "readOnly")?.unwrap_or(default_read_only);

    let has_address = obj.get_exact("address").is_some();
    let has_port = obj.get_exact("port").is_some();
    let has_tls = obj.get_exact("tls").is_some();
    let has_insecure = obj.get_exact("allowInsecurePlaintext").is_some();
    let has_mark = obj.get_exact("routingMark").is_some();
    let has_table = obj.get_exact("routingTable").is_some();
    let has_tcp_fields = has_address || has_port || has_tls || has_insecure || has_mark
        || has_table || obj.get_exact("tcpNoDelay").is_some();

    let has_unix_path = obj.get_exact("unixPath").is_some();
    let has_unix_mode = obj.get_exact("unixMode").is_some();
    let has_unix_fields = has_unix_path || has_unix_mode;

    let has_pipe = obj.get_exact("pipeName").is_some();

    let kinds = u8::from(has_tcp_fields) + u8::from(has_unix_fields) + u8::from(has_pipe);
    if kinds != 1 {
        return Err(invalid(
            obj.path(),
            "each general.api.listen entry must specify exactly one of TCP (address/port), unixPath, or pipeName",
        ));
    }

    let endpoint = if has_tcp_fields {
        let addr_path = obj.field_path("address");
        let ip = required_string(&mut obj, "address")?
            .parse::<IpAddr>()
            .map_err(|_| invalid(&addr_path, "expected a literal IP address"))?
            .to_canonical();
        if ip.is_multicast() {
            return Err(invalid(&addr_path, "API listener IP cannot be multicast"));
        }
        let port_path = obj.field_path("port");
        let port_val = required(&mut obj, "port")?;
        let port_u64 = integer(&port_path, &port_val)?;
        let port = u16::try_from(port_u64)
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| invalid(&port_path, "expected a port in 1..=65535"))?;

        let tcp_no_delay = optional_bool(&mut obj, "tcpNoDelay")?.unwrap_or(true);
        let allow_insecure_plaintext_path = has_insecure.then(|| obj.field_path("allowInsecurePlaintext"));
        let allow_insecure_plaintext = optional_bool(&mut obj, "allowInsecurePlaintext")?.unwrap_or(false);

        let mark_path = obj.field_path("routingMark");
        let routing_mark = match obj.take_exact("routingMark") {
            Some(val) => {
                let raw = integer(&mark_path, &val)?;
                u32::try_from(raw)
                    .map_err(|_| invalid(&mark_path, "routingMark must fit in u32"))?
            }
            None => 0,
        };
        if routing_mark > 0
            && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android)
        {
            warnings.push(ConfigWarning {
                path: mark_path,
                message: "routingMark > 0 is ignored on non-Linux/Android hosts".into(),
            });
        }

        let table_path = obj.field_path("routingTable");
        let routing_table = match obj.take_exact("routingTable") {
            Some(val) => {
                let raw = integer(&table_path, &val)?;
                let table = i32::try_from(raw)
                    .map_err(|_| invalid(&table_path, "routingTable must be in 0..=2147483647"))?;
                if routing_mark > 0 {
                    return Err(invalid(
                        &table_path,
                        "routingTable cannot be combined with non-zero routingMark",
                    ));
                }
                if tun_platform != TunHostPlatform::FreeBsd {
                    return Err(invalid(
                        &table_path,
                        "routingTable (SO_SETFIB) is only supported on FreeBSD",
                    ));
                }
                Some(table)
            }
            None => None,
        };

        let tls = take_object(&mut obj, "tls")?;
        let path = obj.path().to_owned();
        obj.finish()?;
        PendingEndpoint::Tcp {
            address: SocketAddr::new(ip, port),
            tcp_no_delay,
            path,
            tls,
            allow_insecure_plaintext,
            allow_insecure_plaintext_path,
            routing_mark,
            routing_table,
        }
    } else if has_unix_fields {
        let unix_path_field = obj.field_path("unixPath");
        let unix_path = required_string(&mut obj, "unixPath")?;
        let mode_path = obj.field_path("unixMode");
        let mode_value = obj.take_exact("unixMode");
        let (is_abstract, mode) = validate_unix_socket_path(
            &unix_path,
            &unix_path_field,
            mode_value.as_ref(),
            Some(&mode_path),
            tun_platform,
            "unixPath management listener is only supported on Unix platforms",
        )?;
        obj.finish()?;
        PendingEndpoint::Unix {
            path_value: unix_path.into_boxed_str(),
            error_path: unix_path_field,
            mode,
            is_abstract,
        }
    } else {
        let pipe_path_field = obj.field_path("pipeName");
        let raw_pipe = required_string(&mut obj, "pipeName")?;
        let (pipe_name, device_path) = normalize_pipe_name(&raw_pipe, &pipe_path_field)?;
        if tun_platform != TunHostPlatform::Windows {
            let _ = (&pipe_name, &device_path);
            return Err(invalid(
                &pipe_path_field,
                "pipeName management listener is only supported on Windows",
            ));
        }
        obj.finish()?;
        PendingEndpoint::Pipe {
            pipe_name: pipe_name.into_boxed_str(),
            device_path: device_path.into_boxed_str(),
            error_path: pipe_path_field,
        }
    };

    Ok(PendingListener {
        protocols,
        read_only,
        endpoint,
    })
}

pub(super) fn parse_unix_mode(value: &Value, path: &str) -> Result<u32, ConfigError> {
    let mode = match value {
        Value::String(s) => {
            u32::from_str_radix(s, 8).map_err(|_| invalid(path, "invalid octal unixMode"))?
        }
        Value::Number(_) => {
            let n = integer(path, value)?;
            u32::try_from(n).map_err(|_| invalid(path, "unixMode out of range"))?
        }
        _ => return Err(wrong_type(path, "octal string or integer")),
    };
    if mode > 0o777 {
        return Err(invalid(path, "unixMode must not exceed 0o777"));
    }
    Ok(mode)
}

fn normalize_pipe_name(raw: &str, path: &str) -> Result<(String, String), ConfigError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(invalid(path, "pipeName must be non-empty without NUL bytes"));
    }
    let name = raw
        .strip_prefix(r"\\.\pipe\")
        .or_else(|| raw.strip_prefix("//./pipe/"))
        .unwrap_or(raw);
    if name.is_empty() || name.contains(['/', '\\']) || name.contains("..") {
        return Err(invalid(
            path,
            r"pipeName must be a local Windows pipe name or \\.\pipe\<name> without path separators",
        ));
    }
    Ok((name.to_owned(), format!(r"\\.\pipe\{name}")))
}

pub(super) fn validate_unix_socket_path(
    unix_path: &str,
    unix_path_field: &str,
    mode_value: Option<&Value>,
    mode_path: Option<&str>,
    tun_platform: TunHostPlatform,
    windows_unsupported_reason: &'static str,
) -> Result<(bool, Option<u32>), ConfigError> {
    if unix_path.is_empty() || unix_path.contains('\0') {
        return Err(invalid(
            unix_path_field,
            "unixPath must be non-empty without NUL bytes",
        ));
    }
    let is_abstract = unix_path.starts_with('@');
    if let Some(abstract_name) = unix_path
        .strip_prefix("@@")
        .or_else(|| unix_path.strip_prefix('@'))
        && (abstract_name.is_empty() || abstract_name.len() > 107)
    {
        return Err(invalid(
            unix_path_field,
            "abstract Unix socket name after @ or @@ must be 1..=107 UTF-8 bytes",
        ));
    }
    let mode = match (mode_value, mode_path) {
        (Some(val), Some(mp)) => {
            if is_abstract {
                return Err(invalid(
                    mp,
                    "unixMode is forbidden on abstract Unix sockets",
                ));
            }
            Some(parse_unix_mode(val, mp)?)
        }
        _ => None,
    };
    if tun_platform == TunHostPlatform::Windows {
        return Err(invalid(unix_path_field, windows_unsupported_reason));
    }
    if is_abstract && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android) {
        return Err(invalid(
            unix_path_field,
            "abstract Unix sockets (@/@@) are only supported on Linux and Android",
        ));
    }
    if !is_abstract && unix_path.len() > super::server_plan::fs_unix_path_max_bytes(tun_platform) {
        return Err(invalid(
            unix_path_field,
            "filesystem unixPath exceeds platform sockaddr_un.sun_path length limit",
        ));
    }
    Ok((is_abstract, mode))
}

pub(super) fn canonical_unix_socket_key(path: &str, is_abstract: bool) -> Vec<u8> {
    if !is_abstract {
        let mut out = Vec::with_capacity(2 + path.len());
        out.extend_from_slice(b"F:");
        out.extend_from_slice(path.as_bytes());
        return out;
    }
    if let Some(name) = path.strip_prefix("@@") {
        let mut out = Vec::with_capacity(108);
        out.push(0);
        out.extend_from_slice(name.as_bytes());
        out.resize(108, 0);
        return out;
    }
    let name = path.strip_prefix('@').unwrap_or(path);
    let mut out = Vec::with_capacity(1 + name.len());
    out.push(0);
    out.extend_from_slice(name.as_bytes());
    out
}

fn parse_api_tls(
    mut settings: JsonObject,
    certificates: &mut Certificates<'_>,
    protocols: &[NativeApiProtocol],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(RawTlsServerPlan, bool), ConfigError> {
    let path = settings.path().to_owned();
    let has_grpc = protocols.contains(&NativeApiProtocol::Grpc);
    let default_alpn = if has_grpc {
        vec![Value::from("h2"), Value::from("http/1.1")]
    } else {
        vec![Value::from("http/1.1")]
    };
    let alpn_path = settings.field_path("alpn");
    let alpn = match settings.take_exact("alpn") {
        Some(Value::Array(vals)) => {
            let mut seen = HashSet::with_capacity(vals.len());
            let mut has_h2 = false;
            let mut has_http1 = false;
            let mut tokens = Vec::with_capacity(vals.len());
            for (idx, v) in vals.iter().enumerate() {
                let Some(s) = v.as_str() else {
                    return Err(wrong_type(format!("{alpn_path}[{idx}]"), "string"));
                };
                if !matches!(s, "http/1.1" | "h2") {
                    return Err(invalid(
                        format!("{alpn_path}[{idx}]"),
                        "general.api.listen[].tls.alpn only supports \"http/1.1\" and \"h2\"",
                    ));
                }
                if !seen.insert(s) {
                    return Err(invalid(
                        format!("{alpn_path}[{idx}]"),
                        "duplicate ALPN token in general.api.listen[].tls.alpn",
                    ));
                }
                if s == "h2" {
                    has_h2 = true;
                } else if s == "http/1.1" {
                    has_http1 = true;
                }
                tokens.push(s);
            }
            if !matches!(
                tokens.as_slice(),
                [] | ["http/1.1" | "h2"] | ["h2", "http/1.1"]
            ) {
                return Err(invalid(
                    &alpn_path,
                    "general.api.listen[].tls.alpn explicit value must be one of [\"http/1.1\"], [\"h2\"], [\"h2\", \"http/1.1\"], or []",
                ));
            }
            if has_grpc && !has_h2 {
                return Err(invalid(
                    &alpn_path,
                    "API TLS listener enabling \"grpc\" requires \"h2\" in tls.alpn",
                ));
            }
            if !has_grpc && has_h2 && !has_http1 {
                return Err(invalid(
                    &alpn_path,
                    "API TLS listener without \"grpc\" cannot restrict tls.alpn to [\"h2\"] only",
                ));
            }
            Value::Array(vals)
        }
        Some(_) => return Err(wrong_type(alpn_path, "array")),
        None => Value::Array(default_alpn),
    };

    let reject_unknown_sni = optional_bool(&mut settings, "rejectUnknownSni")?.unwrap_or(false);
    let options = tls_options(&mut settings, StreamNetwork::Tcp, None)?;
    let client_auth = super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
    let (entries, inplace_acme_tags) = server_entries(&mut settings, certificates)?;
    settings.finish()?;

    let err_path = path.clone();
    let plan = crate::TlsPlan::native_server_entries(
        crate::tls::parse_raw_alpn_value(Some(alpn), &alpn_path)?,
        entries,
        inplace_acme_tags,
    )
    .with_raw_options(options)
    .with_reject_unknown_sni(reject_unknown_sni);
    let raw_server = plan
        .raw_server()
        .cloned()
        .ok_or_else(|| invalid(err_path, "compiled server TLS plan missing"))?
        .with_client_auth(client_auth);
    Ok((raw_server, reject_unknown_sni))
}

fn tcp_addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    tcp_addrs_collide_dual_stack(a, true, b, true)
}

pub(super) fn tcp_addrs_collide_dual_stack(
    a: SocketAddr,
    a_dual_stack: bool,
    b: SocketAddr,
    b_dual_stack: bool,
) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let a_ip = a.ip().to_canonical();
    let b_ip = b.ip().to_canonical();
    if a_ip == b_ip {
        return true;
    }
    let a_v4_wild = a_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        || (a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && a_dual_stack);
    let b_v4_wild = b_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        || (b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && b_dual_stack);
    let a_covers_v4 = matches!(a_ip, IpAddr::V4(_))
        || (a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && a_dual_stack);
    let b_covers_v4 = matches!(b_ip, IpAddr::V4(_))
        || (b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && b_dual_stack);
    let a_v6_wild = a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let b_v6_wild = b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);

    (a_v4_wild && b_covers_v4)
        || (b_v4_wild && a_covers_v4)
        || (a_v6_wild && b_ip.is_ipv6())
        || (b_v6_wild && a_ip.is_ipv6())
}

#[cfg(test)]
mod api_validation_tests {
    use std::net::SocketAddr;

    use serde_json::json;

    use super::{tcp_addrs_collide, tcp_addrs_collide_dual_stack};
    use crate::{
        TunHostPlatform, parse_native_config_json, parse_native_config_json_for_platform,
    };

    #[test]
    fn api_disabled_with_multiple_known_siblings_warns_and_ignores_while_unknown_fails() {
        let disabled_multi = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": false,
                    "secret": "old-secret-1234567890",
                    "listen": [{"address": "127.0.0.1", "port": 19090}],
                    "protocols": ["weneedHttp", "clashCompat"],
                    "readOnly": true,
                    "cors": {"allowOrigins": ["http://127.0.0.1:3000"]},
                    "ui": {"dir": "./ui"}
                }
            },
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18912},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&disabled_multi.to_string()).unwrap();
        assert!(!plan.api().enabled);
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.message.contains("general.api is disabled")),
            "expected disabled API warning, got {:?}",
            plan.warnings()
        );

        // Negative: unknown sibling key must still be rejected.
        let disabled_unknown = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": false,
                    "secret": "old-secret-1234567890",
                    "unknownField": true
                }
            },
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18913},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(parse_native_config_json(&disabled_unknown.to_string()).is_err());
    }

    #[test]
    fn dual_stack_ipv6_wildcard_collides_with_ipv4_api_and_inbound_listeners() {
        let v6_any: SocketAddr = "[::]:19091".parse().unwrap();
        let v4_any: SocketAddr = "0.0.0.0:19091".parse().unwrap();
        let v4_lo: SocketAddr = "127.0.0.1:19091".parse().unwrap();
        let v6_lo: SocketAddr = "[::1]:19091".parse().unwrap();
        let v4_other_port: SocketAddr = "127.0.0.1:19092".parse().unwrap();

        assert!(tcp_addrs_collide(v6_any, v4_any));
        assert!(tcp_addrs_collide(v6_any, v4_lo));
        assert!(tcp_addrs_collide(v4_lo, v6_any));
        assert!(!tcp_addrs_collide(v4_any, v6_lo));
        assert!(!tcp_addrs_collide(v6_lo, v4_lo));
        assert!(!tcp_addrs_collide(v6_any, v4_other_port));

        // Explicit dualStack=false on [::]:P does not collide with IPv4, whereas dualStack=true does.
        assert!(tcp_addrs_collide_dual_stack(v6_any, true, v4_lo, false));
        assert!(!tcp_addrs_collide_dual_stack(v6_any, false, v4_lo, false));

        // End-to-end config check: dualStack inbound [::]:19091 vs API 127.0.0.1:19091 must error.
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "readOnly": true,
                    "listen": [{"address": "127.0.0.1", "port": 19091}]
                }
            },
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "::", "port": 19091, "dualStack": true},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let err = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .expect_err("dualStack [::]:P inbound must collide with 127.0.0.1:P API listener");
        assert!(err.to_string().contains("collides"), "{err}");
    }

    #[test]
    fn filesystem_unix_path_enforces_platform_sun_path_limits() {
        let path_103 = format!("/tmp/{}", "a".repeat(98)); // len == 103
        let path_104 = format!("/tmp/{}", "a".repeat(99)); // len == 104
        let path_107 = format!("/tmp/{}", "a".repeat(102)); // len == 107
        let path_108 = format!("/tmp/{}", "a".repeat(103)); // len == 108

        let make_cfg = |unix_path: &str| {
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "s",
                    "protocol": "socks",
                    "listen": {"unixPath": unix_path},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string()
        };

        // Linux & Android allow up to 107 bytes and reject 108.
        assert!(parse_native_config_json_for_platform(&make_cfg(&path_107), None, TunHostPlatform::Linux).is_ok());
        assert!(parse_native_config_json_for_platform(&make_cfg(&path_108), None, TunHostPlatform::Linux).is_err());
        assert!(parse_native_config_json_for_platform(&make_cfg(&path_107), None, TunHostPlatform::Android).is_ok());
        assert!(parse_native_config_json_for_platform(&make_cfg(&path_108), None, TunHostPlatform::Android).is_err());

        // macOS, iOS, FreeBSD allow up to 103 bytes and reject 104.
        for plat in [TunHostPlatform::MacOs, TunHostPlatform::Ios, TunHostPlatform::FreeBsd] {
            assert!(
                parse_native_config_json_for_platform(&make_cfg(&path_103), None, plat).is_ok(),
                "103-byte unixPath should succeed on {plat:?}"
            );
            assert!(
                parse_native_config_json_for_platform(&make_cfg(&path_104), None, plat).is_err(),
                "104-byte unixPath must fail on {plat:?}"
            );
        }
    }
}
