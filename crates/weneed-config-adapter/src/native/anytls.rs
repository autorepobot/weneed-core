// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `AnyTLS` inbound and outbound parsers and shared validation.

use std::collections::HashSet;
use std::fmt;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::{Zeroize, Zeroizing};

use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, NativeConnectionPolicyPlan, PolicyReferences, parse_account_control,
    take_positive_timeout,
};
use super::direct_inbound::{DirectTarget, parse_host_port};
use super::security::{
    ProxyOutboundSecurityOptions, RawProxyInboundKind, RawProxyOutboundKind,
    parse_proxy_inbound_security, parse_proxy_outbound_security,
};
use super::tun::TunHostPlatform;
use super::{
    empty_object, integer, invalid, missing, optional_bool, required_string, sha256_bytes,
    take_array, take_object, wrong_type,
};
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::{AddressPlan, ConfigError, ConfigWarning, StreamPlan, StreamSecurityPlan};

const MAX_PADDING_STOP: u32 = 256;
const MAX_PADDING_RANGE_VALUE: u32 = 1_048_576;
const MAX_PADDING_RAW_BYTES: usize = u16::MAX as usize;
/// Largest `paddingScheme` payload that fits alongside the 7-byte `AnyTLS` frame header
/// inside one standard 16 KiB TLS plaintext record (`16_384 - 7 = 16_377`).
const MAX_SINGLE_TLS_RECORD_PADDING_RAW_BYTES: usize = 16_384 - 7;
const MAX_CLIENT_METADATA_BYTES: usize = 255;

/// Default 8-packet `AnyTLS` padding scheme (`stop=8`, packets `0..=7`), byte-identical to
/// `sing-box 1.14.4`, `Mihomo 1.19.34`, and `Shoes 0.3.8`.
pub const ANYTLS_DEFAULT_PADDING_SCHEME: [&str; 9] = [
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Returns the 32-byte `AnyTLS` wire authentication digest `SHA256(password)`.
#[must_use]
pub fn anytls_password_sha256(password: &str) -> [u8; 32] {
    sha256_bytes(password.as_bytes())
}

/// Derives domain-separated non-credential `AnyTLS` `accountId`:
/// `anytls:<SHA256("weneed-account-id:anytls:" + password)_hex_12>`.
#[must_use]
pub fn anytls_account_id(password: &str) -> Box<str> {
    let mut material = Zeroizing::new(Vec::with_capacity(25 + password.len()));
    material.extend_from_slice(b"weneed-account-id:anytls:");
    material.extend_from_slice(password.as_bytes());
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(7 + 12);
    out.push_str("anytls:");
    for &b in digest.iter().take(6) {
        if let (Some(&hi), Some(&lo)) = (
            HEX_LOWER.get(usize::from(b >> 4)),
            HEX_LOWER.get(usize::from(b & 0x0f)),
        ) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out.into_boxed_str()
}

fn validate_password_text(raw: &str, path: &str) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.bytes().all(|b| b.is_ascii_whitespace()) {
        return Err(invalid(
            path,
            "AnyTLS password must be non-empty and not all ASCII whitespace",
        ));
    }
    Ok(())
}

/// Validated `settings.fallbacks[].dest` target for `AnyTLS` inbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnyTlsFallbackDest {
    Tcp(DirectTarget),
    Unix(Box<str>),
}

/// Validated `settings.fallbacks[]` entry for `AnyTLS` inbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnyTlsFallbackPlan {
    pub sni: Box<str>,
    pub alpn: Box<str>,
    pub path: Box<str>,
    pub dest: AnyTlsFallbackDest,
    pub proxy_protocol: u8,
}

/// Matches a connection `(sni, alpn, http_path)` against configured `fallbacks[]` using
/// backtracking specificity `(sni_exact, alpn_exact, path_exact)`.
#[must_use]
pub fn match_fallback<'a>(
    fallbacks: &'a [AnyTlsFallbackPlan],
    conn_sni: &str,
    conn_alpn: &str,
    http_path: Option<&[u8]>,
) -> Option<&'a AnyTlsFallbackPlan> {
    let norm_sni = conn_sni.trim_end_matches('.').to_ascii_lowercase();
    let norm_alpn = conn_alpn.to_ascii_lowercase();
    let mut best: Option<((u8, u8, u8), &AnyTlsFallbackPlan)> = None;
    for fb in fallbacks {
        if !fb.sni.is_empty() && fb.sni.as_ref() != norm_sni {
            continue;
        }
        if !fb.alpn.is_empty() && fb.alpn.as_ref() != norm_alpn {
            continue;
        }
        if !fb.path.is_empty() && http_path != Some(fb.path.as_bytes()) {
            continue;
        }
        let weight = (
            u8::from(!fb.sni.is_empty()),
            u8::from(!fb.alpn.is_empty()),
            u8::from(!fb.path.is_empty()),
        );
        if best.is_none_or(|(best_w, _)| weight > best_w) {
            best = Some((weight, fb));
        }
    }
    best.map(|(_, fb)| fb)
}

/// Validated `AnyTLS` inbound user account.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeAnyTlsInboundUser {
    password: Zeroizing<Box<str>>,
    password_sha256: [u8; 32],
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
}

impl NativeAnyTlsInboundUser {
    #[must_use]
    pub fn from_validated(validated: AnyTlsLiveUserValidated) -> Self {
        Self {
            password: validated.password,
            password_sha256: validated.password_sha256,
            account_id: validated.account_id,
            name: validated.name,
            control: validated.control,
        }
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn password_sha256(&self) -> [u8; 32] {
        self.password_sha256
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeAnyTlsInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeAnyTlsInboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Raw API input for adding one `AnyTLS` inbound account at runtime (`general.api`).
#[derive(Clone, Copy)]
pub struct AnyTlsLiveUserInput<'a> {
    pub password: &'a str,
    pub name: &'a str,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated `AnyTLS` inbound account ready for live API insertion.
#[derive(Clone, Eq, PartialEq)]
pub struct AnyTlsLiveUserValidated {
    pub password: Zeroizing<Box<str>>,
    pub password_sha256: [u8; 32],
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

impl fmt::Debug for AnyTlsLiveUserValidated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsLiveUserValidated")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validates a replacement password when patching a live `AnyTLS` user.
///
/// # Errors
/// Returns an error if empty, all-ASCII-whitespace, or colliding by `SHA256(password)`.
pub fn validate_anytls_live_password(
    raw_password: &str,
    self_digest: Option<[u8; 32]>,
    existing_digests: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if raw_password.is_empty() || raw_password.bytes().all(|b| b.is_ascii_whitespace()) {
        return Err("AnyTLS password must be non-empty and not all ASCII whitespace".to_owned());
    }
    let digest = anytls_password_sha256(raw_password);
    let collides = existing_digests
        .iter()
        .any(|other| *other == digest && Some(*other) != self_digest);
    if collides {
        return Err("duplicate AnyTLS password hash in inbound".to_owned());
    }
    Ok(digest)
}

/// Validates one dynamically added `AnyTLS` user against startup password, collision, time-window,
/// and policy rules.
///
/// # Errors
/// Returns a concise redacted error string if validation fails.
pub fn validate_anytls_live_user(
    input: &AnyTlsLiveUserInput<'_>,
    existing_digests: &[[u8; 32]],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<AnyTlsLiveUserValidated, String> {
    let password_sha256 = validate_anytls_live_password(input.password, None, existing_digests)?;
    if input.name.contains('\0') {
        return Err("AnyTLS user name cannot contain NUL bytes".to_owned());
    }
    if let (Some(nb), Some(exp)) = (input.not_before_unix_ms, input.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    if let Some(policy_name) = input.policy
        && (policy_name.is_empty() || connection_policy.profile(policy_name).is_none())
    {
        return Err(format!("unknown connectionPolicy profile '{policy_name}'"));
    }
    Ok(AnyTlsLiveUserValidated {
        password: Zeroizing::new(input.password.into()),
        password_sha256,
        account_id: anytls_account_id(input.password),
        name: input.name.into(),
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
    })
}

/// Validated `protocol: "anytls"` native JSON inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAnyTlsInboundPlan {
    users: Box<[NativeAnyTlsInboundUser]>,
    push_padding_scheme: bool,
    padding_scheme: Box<[Box<str>]>,
    udp_relay: bool,
    udp_nat: super::tun::NativeTunUdpNatPlan,
    fallbacks: Box<[AnyTlsFallbackPlan]>,
}

impl NativeAnyTlsInboundPlan {
    #[must_use]
    pub fn users(&self) -> &[NativeAnyTlsInboundUser] {
        &self.users
    }

    #[must_use]
    pub const fn push_padding_scheme(&self) -> bool {
        self.push_padding_scheme
    }

    #[must_use]
    pub fn padding_scheme(&self) -> &[Box<str>] {
        &self.padding_scheme
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_nat(&self) -> super::tun::NativeTunUdpNatPlan {
        self.udp_nat
    }

    #[must_use]
    pub fn fallbacks(&self) -> &[AnyTlsFallbackPlan] {
        &self.fallbacks
    }
}

/// UDP encapsulation format for `AnyTLS` outbounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AnyTlsUdpEncoding {
    #[default]
    SingUotV2,
    SingUotV1,
}

/// Validated `AnyTLS` outbound serial idle-session pool policy (`settings.sessionPool`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeAnyTlsSessionPoolPlan {
    pub enabled: bool,
    pub check_interval_secs: u64,
    pub idle_timeout_secs: u64,
    pub min_idle_sessions: usize,
    pub max_idle_sessions: usize,
}

impl Default for NativeAnyTlsSessionPoolPlan {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_secs: 30,
            idle_timeout_secs: 30,
            min_idle_sessions: 0,
            max_idle_sessions: 0,
        }
    }
}

/// Validated `protocol: "anytls"` native JSON outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeAnyTlsOutboundPlan {
    endpoint: crate::OutboundServerEndpointPlan,
    password: Zeroizing<Box<str>>,
    password_sha256: [u8; 32],
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: Option<AnyTlsUdpEncoding>,
    udp_association_mode: super::tun::UdpAssociationMode,
    padding_scheme: Box<[Box<str>]>,
    accept_server_padding_update: bool,
    session_pool: NativeAnyTlsSessionPoolPlan,
    client_metadata: Box<str>,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
}

impl Drop for NativeAnyTlsOutboundPlan {
    fn drop(&mut self) {
        self.password_sha256.zeroize();
    }
}

impl fmt::Debug for NativeAnyTlsOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeAnyTlsOutboundPlan")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_encoding", &self.udp_encoding)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("padding_scheme", &self.padding_scheme)
            .field(
                "accept_server_padding_update",
                &self.accept_server_padding_update,
            )
            .field("session_pool", &self.session_pool)
            .field("client_metadata", &self.client_metadata)
            .field("domain_resolver", &self.domain_resolver)
            .field("dial_sources", &self.dial_sources)
            .finish_non_exhaustive()
    }
}

impl NativeAnyTlsOutboundPlan {
    /// Returns the configured network or Unix server, including discovery settings.
    #[must_use]
    pub const fn endpoint(&self) -> &crate::OutboundServerEndpointPlan {
        &self.endpoint
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn password_sha256(&self) -> [u8; 32] {
        self.password_sha256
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
    pub const fn udp_encoding(&self) -> Option<AnyTlsUdpEncoding> {
        self.udp_encoding
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub fn padding_scheme(&self) -> &[Box<str>] {
        &self.padding_scheme
    }

    #[must_use]
    pub const fn accept_server_padding_update(&self) -> bool {
        self.accept_server_padding_update
    }

    #[must_use]
    pub const fn session_pool(&self) -> NativeAnyTlsSessionPoolPlan {
        self.session_pool
    }

    #[must_use]
    pub fn client_metadata(&self) -> &str {
        &self.client_metadata
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub const fn dial_sources(&self) -> DirectDialSources {
        self.dial_sources
    }
}

fn default_padding_scheme_lines() -> Box<[Box<str>]> {
    ANYTLS_DEFAULT_PADDING_SCHEME
        .iter()
        .map(|s| (*s).into())
        .collect()
}

fn parse_canonical_u32(raw: &str) -> Option<u32> {
    if raw == "0" {
        return Some(0);
    }
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn parse_padding_range(
    token: &str,
    max_bound: u32,
    allow_zero_zero: bool,
) -> Result<(), &'static str> {
    let Some((min_str, max_str)) = token.split_once('-') else {
        return Err("padding interval must be min-max");
    };
    let (Some(min), Some(max)) = (
        parse_canonical_u32(min_str),
        parse_canonical_u32(max_str),
    ) else {
        return Err("padding interval bounds must be canonical non-negative integers");
    };
    if min == 0 && max == 0 {
        return if allow_zero_zero {
            Ok(())
        } else {
            Err("0-0 padding interval is only allowed on packet 0")
        };
    }
    if min == 0 || min > max || max > max_bound {
        return Err("padding interval must satisfy 1 <= min <= max within packet limit");
    }
    Ok(())
}

fn validate_padding_line(line: &str, seen_keys: &mut HashSet<String>) -> Result<bool, &'static str> {
    if line
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b <= 0x1F || b == 0x7F)
    {
        return Err("paddingScheme line cannot contain newlines or ASCII control characters");
    }
    let Some((key, value)) = line.split_once('=') else {
        return Err("paddingScheme line must have key=value format");
    };
    if !seen_keys.insert(key.to_owned()) {
        return Err("duplicate key in paddingScheme");
    }
    if key == "stop" {
        let stop = parse_canonical_u32(value)
            .ok_or("paddingScheme stop value must be a canonical non-negative integer")?;
        if stop > MAX_PADDING_STOP {
            return Err("paddingScheme stop cannot exceed 256");
        }
        return Ok(true);
    }
    let pkt = parse_canonical_u32(key)
        .ok_or("paddingScheme key must be 'stop' or a canonical non-negative packet index")?;
    if pkt == 0 {
        if value.is_empty() || value.contains(',') || value == "c" {
            return Err("packet 0 paddingScheme must be a single min-max range");
        }
        parse_padding_range(value, u32::from(u16::MAX), true)?;
        return Ok(false);
    }
    if value.is_empty() {
        return Ok(false);
    }
    for segment in value.split(',') {
        if segment == "c" {
            continue;
        }
        parse_padding_range(segment, MAX_PADDING_RANGE_VALUE, false)?;
    }
    Ok(false)
}

fn joined_padding_scheme_len(lines: &[Box<str>]) -> usize {
    lines
        .iter()
        .map(|line| line.len())
        .sum::<usize>()
        .saturating_add(lines.len().saturating_sub(1))
}

fn parse_padding_scheme_array(
    value: Value,
    path: &str,
) -> Result<Box<[Box<str>]>, ConfigError> {
    let Value::Array(items) = value else {
        return Err(wrong_type(path, "array"));
    };
    if items.is_empty() {
        return Err(invalid(
            path,
            "paddingScheme cannot be empty; omit it to use the default scheme",
        ));
    }
    let mut lines: Vec<Box<str>> = Vec::with_capacity(items.len());
    let mut seen_keys = HashSet::new();
    let mut has_stop = false;
    let mut raw_bytes = items.len().saturating_sub(1);
    for (idx, item) in items.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let Value::String(line) = item else {
            return Err(wrong_type(item_path, "string"));
        };
        let is_stop =
            validate_padding_line(&line, &mut seen_keys).map_err(|msg| invalid(&item_path, msg))?;
        has_stop |= is_stop;
        raw_bytes = raw_bytes.saturating_add(line.len());
        if raw_bytes > MAX_PADDING_RAW_BYTES {
            return Err(invalid(
                &item_path,
                "joined paddingScheme exceeds 65535 byte wire limit",
            ));
        }
        lines.push(line.into_boxed_str());
    }
    if !has_stop {
        return Err(invalid(path, "paddingScheme must declare stop=<count>"));
    }
    Ok(lines.into_boxed_slice())
}

pub(super) fn take_exact_string(object: &mut JsonObject, field: &str) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(wrong_type(path, "string")),
    }
}

pub(super) fn parse_fallback_entry(
    value: Value,
    path: String,
    tun_platform: TunHostPlatform,
) -> Result<AnyTlsFallbackPlan, ConfigError> {
    let mut obj = JsonObject::from_value(value, path)?;

    let sni_path = obj.field_path("sni");
    let raw_sni = take_exact_string(&mut obj, "sni")?.unwrap_or_default();
    if raw_sni.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(invalid(
            &sni_path,
            "fallback sni cannot contain whitespace or ASCII control characters",
        ));
    }
    let sni = raw_sni
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .into_boxed_str();

    let alpn_path = obj.field_path("alpn");
    let raw_alpn = take_exact_string(&mut obj, "alpn")?.unwrap_or_default();
    if raw_alpn.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(invalid(
            &alpn_path,
            "fallback alpn cannot contain ASCII control characters",
        ));
    }
    let alpn = raw_alpn.to_ascii_lowercase().into_boxed_str();

    let path_field = obj.field_path("path");
    let http_path = take_exact_string(&mut obj, "path")?.unwrap_or_default();
    if !http_path.is_empty() {
        if !http_path.starts_with('/') {
            return Err(invalid(
                &path_field,
                "non-empty fallback path must start with '/'",
            ));
        }
        if http_path.contains('?') {
            return Err(invalid(
                &path_field,
                "fallback path cannot contain '?' query strings",
            ));
        }
        if http_path.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(invalid(
                &path_field,
                "fallback path cannot contain ASCII whitespace or control characters",
            ));
        }
    }

    let dest_path = obj.field_path("dest");
    let raw_dest = required_string(&mut obj, "dest")?;
    if raw_dest.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(invalid(
            &dest_path,
            "fallback dest cannot contain ASCII control characters",
        ));
    }
    let dest = if raw_dest.starts_with('/')
        || raw_dest.starts_with('@')
        || raw_dest.starts_with("./")
        || raw_dest.starts_with("../")
    {
        let _ = super::api::validate_unix_socket_path(
            &raw_dest,
            &dest_path,
            None,
            None,
            tun_platform,
            "Unix domain fallback dest is only supported on Unix platforms",
        )?;
        AnyTlsFallbackDest::Unix(raw_dest.into_boxed_str())
    } else {
        AnyTlsFallbackDest::Tcp(parse_host_port(&raw_dest, &dest_path)?)
    };

    let pp_path = obj.field_path("proxyProtocol");
    let proxy_protocol = match obj.take_exact("proxyProtocol") {
        None => 0_u8,
        Some(val) => {
            let n = integer(&pp_path, &val)?;
            u8::try_from(n)
                .ok()
                .filter(|&v| v <= 2)
                .ok_or_else(|| invalid(&pp_path, "fallback proxyProtocol must be 0, 1, or 2"))?
        }
    };

    obj.finish()?;
    Ok(AnyTlsFallbackPlan {
        sni,
        alpn,
        path: http_path.into_boxed_str(),
        dest,
        proxy_protocol,
    })
}

fn reject_forbidden_tunnel_fields(object: &mut JsonObject, role: &str) -> Result<(), ConfigError> {
    if object.take_exact("transport").is_some() {
        return Err(invalid(
            object.field_path("transport"),
            if role == "inbound" {
                "transport is forbidden on anytls inbound"
            } else {
                "transport is forbidden on anytls outbound"
            },
        ));
    }
    if object.take_exact("multiplex").is_some() {
        return Err(invalid(
            object.field_path("multiplex"),
            if role == "inbound" {
                "multiplex is not supported on anytls inbound"
            } else {
                "multiplex is not supported on anytls outbound"
            },
        ));
    }
    Ok(())
}

fn parse_inbound_users(
    settings: &mut JsonObject,
    fallback_warn_path: &str,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Box<[NativeAnyTlsInboundUser]>, ConfigError> {
    let users_path = settings.field_path("users");
    let has_users_key = settings.get_exact("users").is_some();
    let raw_users = if has_users_key {
        take_array(settings, "users")?
    } else {
        Vec::new()
    };

    let mut users = Vec::with_capacity(raw_users.len());
    let mut seen_digests = HashSet::with_capacity(raw_users.len());
    for (idx, item) in raw_users.into_iter().enumerate() {
        let user_path = format!("{users_path}[{idx}]");
        let mut user = JsonObject::from_value(item, user_path)?;
        let pw_path = user.field_path("password");
        let raw_pw = take_exact_string(&mut user, "password")?
            .ok_or_else(|| missing(&user, "password"))?;
        validate_password_text(&raw_pw, &pw_path)?;
        let digest = anytls_password_sha256(&raw_pw);
        if !seen_digests.insert(digest) {
            return Err(invalid(
                &pw_path,
                "duplicate AnyTLS password hash in inbound settings.users",
            ));
        }
        let name_path = user.field_path("name");
        let name = take_exact_string(&mut user, "name")?.unwrap_or_default();
        if name.contains('\0') {
            return Err(invalid(&name_path, "AnyTLS user name cannot contain NUL"));
        }
        let control = parse_account_control(&mut user, policy_refs, startup_now_ms, warnings)?;
        user.finish()?;
        let account_id = anytls_account_id(&raw_pw);
        users.push(NativeAnyTlsInboundUser {
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            password_sha256: digest,
            account_id,
            name: name.into_boxed_str(),
            control,
        });
    }
    if users.is_empty() {
        warnings.push(ConfigWarning {
            path: if has_users_key {
                users_path
            } else {
                fallback_warn_path.to_owned()
            },
            message: "anytls inbound has no configured users; all connections will fail auth until accounts are added via API".into(),
        });
    }
    Ok(users.into_boxed_slice())
}

pub(super) fn parse_inbound_fallbacks_with_label(
    settings: &mut JsonObject,
    tun_platform: TunHostPlatform,
    protocol_label: &str,
) -> Result<(Box<[AnyTlsFallbackPlan]>, String), ConfigError> {
    let fb_path = settings.field_path("fallbacks");
    let raw_fallbacks = if settings.get_exact("fallbacks").is_some() {
        take_array(settings, "fallbacks")?
    } else {
        Vec::new()
    };
    let mut fallbacks = Vec::with_capacity(raw_fallbacks.len());
    let mut seen_triples = HashSet::with_capacity(raw_fallbacks.len());
    for (idx, item) in raw_fallbacks.into_iter().enumerate() {
        let item_path = format!("{fb_path}[{idx}]");
        let parsed = parse_fallback_entry(item, item_path.clone(), tun_platform)?;
        let key = (
            parsed.sni.clone(),
            parsed.alpn.clone(),
            parsed.path.clone(),
        );
        if !seen_triples.insert(key) {
            let msg = match protocol_label {
                "Trojan" => "duplicate Trojan fallback (sni, alpn, path) matcher",
                "VLESS" => "duplicate VLESS fallback (sni, alpn, path) matcher",
                _ => "duplicate AnyTLS fallback (sni, alpn, path) matcher",
            };
            return Err(invalid(&item_path, msg));
        }
        fallbacks.push(parsed);
    }
    Ok((fallbacks.into_boxed_slice(), fb_path))
}

pub(super) fn warn_unmatched_fallback_alpn(
    fallbacks: &[AnyTlsFallbackPlan],
    fb_path: &str,
    stream: Option<&StreamPlan>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let Some(tls) = stream.and_then(|s| match s.security() {
        StreamSecurityPlan::Tls(tls) => tls.raw_server(),
        StreamSecurityPlan::None | StreamSecurityPlan::Reality(_) => None,
    }) else {
        return;
    };
    let server_alpn = tls.alpn();
    for (idx, fb) in fallbacks.iter().enumerate() {
        if fb.alpn.is_empty() {
            continue;
        }
        if !server_alpn
            .iter()
            .any(|token| token.eq_ignore_ascii_case(fb.alpn.as_ref()))
        {
            warnings.push(ConfigWarning {
                path: format!("{fb_path}[{idx}].alpn"),
                message: format!(
                    "fallback alpn \"{}\" is not listed in security.settings.alpn and will never match unless the TLS server advertises it",
                    fb.alpn
                )
                .into(),
            });
        }
    }
}

/// Parses one native JSON `protocol: "anytls"` inbound.
pub(super) fn parse_inbound(
    inbound: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    tun_platform: TunHostPlatform,
    default_udp_nat: Option<super::tun::NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeAnyTlsInboundPlan, Option<StreamPlan>, Option<u64>), ConfigError> {
    reject_forbidden_tunnel_fields(inbound, "inbound")?;

    let settings_explicit = inbound.get_exact("settings").is_some();
    let mut settings = take_object(inbound, "settings")?
        .unwrap_or_else(|| empty_object(inbound.field_path("settings")));
    let fallback_warn_path = if settings_explicit {
        settings.path().to_owned()
    } else {
        inbound.path().to_owned()
    };
    let users = parse_inbound_users(
        &mut settings,
        &fallback_warn_path,
        policy_refs,
        startup_now_ms,
        warnings,
    )?;

    let push_padding_scheme = optional_bool(&mut settings, "pushPaddingScheme")?.unwrap_or(true);
    let pad_path = settings.field_path("paddingScheme");
    let padding_scheme = match settings.take_exact("paddingScheme") {
        None => default_padding_scheme_lines(),
        Some(val) => {
            let parsed = parse_padding_scheme_array(val, &pad_path)?;
            if push_padding_scheme {
                let raw_bytes = joined_padding_scheme_len(&parsed);
                if raw_bytes > MAX_SINGLE_TLS_RECORD_PADDING_RAW_BYTES {
                    warnings.push(ConfigWarning {
                        path: pad_path,
                        message: format!(
                            "The joined paddingScheme is {raw_bytes} bytes, exceeding {MAX_SINGLE_TLS_RECORD_PADDING_RAW_BYTES} bytes. If sent over TLS to a client with a different scheme digest, UpdatePaddingScheme will span multiple standard 16 KiB TLS records."
                        )
                        .into(),
                    });
                }
            } else {
                warnings.push(ConfigWarning {
                    path: pad_path,
                    message: "paddingScheme is ignored because pushPaddingScheme is false".into(),
                });
            }
            parsed
        }
    };

    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let udp_nat = super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "AnyTLS settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    let (fallbacks, fb_path) =
        parse_inbound_fallbacks_with_label(&mut settings, tun_platform, "AnyTLS")?;
    settings.finish()?;

    let (stream, handshake_timeout) = parse_proxy_inbound_security(
        inbound,
        RawProxyInboundKind::AnyTls,
        certificates,
        warnings,
    )?;
    warn_unmatched_fallback_alpn(&fallbacks, &fb_path, stream.as_ref(), warnings);

    Ok((
        NativeAnyTlsInboundPlan {
            users,
            push_padding_scheme,
            padding_scheme,
            udp_relay,
            udp_nat,
            fallbacks,
        },
        stream,
        handshake_timeout,
    ))
}

fn parse_session_pool(
    mut pool: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeAnyTlsSessionPoolPlan, ConfigError> {
    let pool_path = pool.path().to_owned();
    let enabled = optional_bool(&mut pool, "enabled")?.unwrap_or(true);

    let has_interval = pool.get_exact("checkIntervalSecs").is_some();
    let check_interval_secs = take_positive_timeout(&mut pool, "checkIntervalSecs")?.unwrap_or(30);

    let has_idle = pool.get_exact("idleTimeoutSecs").is_some();
    let idle_timeout_secs = take_positive_timeout(&mut pool, "idleTimeoutSecs")?.unwrap_or(30);

    let has_min = pool.get_exact("minIdleSessions").is_some();
    let min_path = pool.field_path("minIdleSessions");
    let min_idle_sessions = match pool.take_exact("minIdleSessions") {
        None => 0,
        Some(val) => {
            let n = integer(&min_path, &val)?;
            usize::try_from(n).map_err(|_| invalid(&min_path, "minIdleSessions out of range"))?
        }
    };

    let has_max = pool.get_exact("maxIdleSessions").is_some();
    let max_path = pool.field_path("maxIdleSessions");
    let max_idle_sessions = match pool.take_exact("maxIdleSessions") {
        None => 0,
        Some(val) => {
            let n = integer(&max_path, &val)?;
            usize::try_from(n).map_err(|_| invalid(&max_path, "maxIdleSessions out of range"))?
        }
    };

    pool.finish()?;

    if max_idle_sessions > 0 && min_idle_sessions > max_idle_sessions {
        return Err(invalid(
            &min_path,
            "sessionPool.minIdleSessions cannot exceed maxIdleSessions",
        ));
    }

    if !enabled {
        if has_interval || has_idle || has_min || has_max {
            warnings.push(ConfigWarning {
                path: pool_path,
                message: "sessionPool sizing/timing fields are ignored when sessionPool.enabled is false".into(),
            });
        }
        return Ok(NativeAnyTlsSessionPoolPlan {
            enabled: false,
            ..NativeAnyTlsSessionPoolPlan::default()
        });
    }

    Ok(NativeAnyTlsSessionPoolPlan {
        enabled: true,
        check_interval_secs,
        idle_timeout_secs,
        min_idle_sessions,
        max_idle_sessions,
    })
}

struct ParsedOutboundSettings {
    password: Zeroizing<Box<str>>,
    password_sha256: [u8; 32],
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: Option<AnyTlsUdpEncoding>,
    udp_association_mode: super::tun::UdpAssociationMode,
    padding_scheme: Box<[Box<str>]>,
    accept_server_padding_update: bool,
    session_pool: NativeAnyTlsSessionPoolPlan,
    client_metadata: Box<str>,
}

fn parse_outbound_settings(
    mut settings: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedOutboundSettings, ConfigError> {
    let pw_path = settings.field_path("password");
    let raw_pw = take_exact_string(&mut settings, "password")?
        .ok_or_else(|| missing(&settings, "password"))?;
    validate_password_text(&raw_pw, &pw_path)?;
    let password_sha256 = anytls_password_sha256(&raw_pw);

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay_path = settings.field_path("udpRelay");
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &udp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let enc_path = settings.field_path("udpEncoding");
    let explicit_enc = match take_exact_string(&mut settings, "udpEncoding")?.as_deref() {
        None => None,
        Some("sing-UoTv2") => Some(AnyTlsUdpEncoding::SingUotV2),
        Some("sing-UoTv1") => Some(AnyTlsUdpEncoding::SingUotV1),
        Some(_) => {
            return Err(invalid(
                &enc_path,
                "anytls outbound udpEncoding must be sing-UoTv2 or sing-UoTv1",
            ));
        }
    };
    if !udp_relay && explicit_enc.is_some() {
        return Err(invalid(&enc_path, "udpEncoding requires udpRelay enabled"));
    }
    let udp_encoding = udp_relay.then(|| explicit_enc.unwrap_or(AnyTlsUdpEncoding::SingUotV2));
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;

    let pad_path = settings.field_path("paddingScheme");
    let padding_scheme = match settings.take_exact("paddingScheme") {
        None => default_padding_scheme_lines(),
        Some(val) => parse_padding_scheme_array(val, &pad_path)?,
    };

    let accept_server_padding_update =
        optional_bool(&mut settings, "acceptServerPaddingUpdate")?.unwrap_or(true);

    let session_pool = match take_object(&mut settings, "sessionPool")? {
        None => NativeAnyTlsSessionPoolPlan::default(),
        Some(pool_obj) => parse_session_pool(pool_obj, warnings)?,
    };

    let meta_path = settings.field_path("clientMetadata");
    let client_metadata = take_exact_string(&mut settings, "clientMetadata")?.unwrap_or_default();
    if client_metadata.len() > MAX_CLIENT_METADATA_BYTES {
        return Err(invalid(
            &meta_path,
            "anytls clientMetadata cannot exceed 255 UTF-8 bytes",
        ));
    }
    if client_metadata.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(invalid(
            &meta_path,
            "anytls clientMetadata cannot contain ASCII control characters",
        ));
    }
    settings.finish()?;

    Ok(ParsedOutboundSettings {
        password: Zeroizing::new(raw_pw.into_boxed_str()),
        password_sha256,
        tcp_relay,
        udp_relay,
        udp_encoding,
        udp_association_mode,
        padding_scheme,
        accept_server_padding_update,
        session_pool,
        client_metadata: client_metadata.into_boxed_str(),
    })
}

/// Parses one native JSON `protocol: "anytls"` outbound.
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    ctx: &mut super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<(NativeAnyTlsOutboundPlan, Option<StreamPlan>, Option<u64>), ConfigError> {
    let super::outbounds::OutboundSecurityCtx {
        certificates,
        dns,
        domain_resolver,
        dial_sources,
        default_fingerprint,
        has_detour,
        tun_platform,
        warnings,
        ..
    } = ctx;
    let domain_resolver = *domain_resolver;
    let dial_sources = *dial_sources;
    let default_fingerprint = *default_fingerprint;
    let has_detour = *has_detour;
    let tun_platform = *tun_platform;
    reject_forbidden_tunnel_fields(object, "outbound")?;
    let super::server_plan::ParsedServerEndpoint {
        endpoint,
        address_path: tcp_address_path,
    } = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        None,
        tun_platform,
    )?;
    let settings_obj = take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let settings = parse_outbound_settings(settings_obj, warnings)?;

    let (stream, handshake_timeout) = parse_proxy_outbound_security(
        object,
        &endpoint,
        ProxyOutboundSecurityOptions {
            kind: RawProxyOutboundKind::AnyTls,
            default_fingerprint,
            has_detour,
        },
        certificates,
        dns,
        warnings,
    )?;

    if !has_detour
        && stream
            .as_ref()
            .is_none_or(|s| matches!(s.security(), StreamSecurityPlan::None))
        && let (Some((address, _)), Some(path)) = (endpoint.network(), tcp_address_path)
    {
        let potentially_public = match address {
            AddressPlan::Ip(ip) => !weneed_routing_core::is_non_global(*ip),
            AddressPlan::Domain(_) => true,
        };
        if potentially_public {
            warnings.push(ConfigWarning {
                path,
                message: "high severity: AnyTLS has no encryption on its connection to this potentially public server".into(),
            });
        }
    }

    Ok((
        NativeAnyTlsOutboundPlan {
            endpoint,
            password: settings.password,
            password_sha256: settings.password_sha256,
            tcp_relay: settings.tcp_relay,
            udp_relay: settings.udp_relay,
            udp_encoding: settings.udp_encoding,
            udp_association_mode: settings.udp_association_mode,
            padding_scheme: settings.padding_scheme,
            accept_server_padding_update: settings.accept_server_padding_update,
            session_pool: settings.session_pool,
            client_metadata: settings.client_metadata,
            domain_resolver,
            dial_sources,
        },
        stream,
        handshake_timeout,
    ))
}
