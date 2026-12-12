// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::anytls::{
    AnyTlsFallbackPlan, parse_inbound_fallbacks_with_label, take_exact_string,
};
use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, PolicyReferences, parse_account_control, sha256_bytes,
};
use super::security::{Role, warn_pq_vision_bypass};
use super::tun::TunHostPlatform;
use super::vless::{needs_plaintext_warning, parse_inbound_multiplex, parse_outbound_multiplex, parse_xudp_mux};
use super::{
    integer, invalid, missing, optional_bool, optional_string, take_array,
    take_object,
};
use crate::config::GeneralLimits;
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::vless::{
    NativeInboundMultiplexPlan, NativeOutboundMultiplexPlan, VisionPaddingPlan, VlessFlow,
    VlessXudpMuxPlan,
};
use crate::{
    AddressPlan, ConfigError, ConfigWarning, StreamNetwork, StreamPlan, StreamSecurityPlan,
    TlsVersions,
};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Returns the 56-byte lowercase ASCII hexadecimal `SHA224(password)` sent in Trojan headers.
#[must_use]
pub fn trojan_password_sha224_hex(password: &str) -> [u8; 56] {
    crate::sha224::hex_digest(password.as_bytes())
}

/// Derives domain-separated non-credential Trojan `accountId`:
/// `trojan:<SHA256("weneed-account-id:trojan:" + password)_hex_12>`.
#[must_use]
pub fn trojan_account_id(password: &str) -> Box<str> {
    let mut material = Zeroizing::new(Vec::with_capacity(25 + password.len()));
    material.extend_from_slice(b"weneed-account-id:trojan:");
    material.extend_from_slice(password.as_bytes());
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(7 + 12);
    out.push_str("trojan:");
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

/// Derives the neutral domain-separated 16-byte Trojan Vision sync marker:
/// `SHA256(b"trojan-vision-id:" || password_utf8_bytes)[0..16]`.
#[must_use]
pub fn trojan_vision_sync_marker(password: &str) -> [u8; 16] {
    let mut material = Zeroizing::new(Vec::with_capacity(17 + password.len()));
    material.extend_from_slice(b"trojan-vision-id:");
    material.extend_from_slice(password.as_bytes());
    let digest = sha256_bytes(&material);
    digest.first_chunk::<16>().copied().unwrap_or([0u8; 16])
}

#[allow(
    clippy::struct_field_names,
    reason = "explicit _bytes suffix makes wire byte units unambiguous across all four Vision padding override fields"
)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct RawVisionPaddingOverride {
    long_threshold_bytes: Option<u32>,
    long_min_bytes: Option<u32>,
    long_max_bytes: Option<u32>,
    short_max_bytes: Option<u32>,
}

fn take_positive_u32_field(object: &mut JsonObject, key: &str) -> Result<Option<u32>, ConfigError> {
    let Some(val) = object.take_exact(key) else {
        return Ok(None);
    };
    let path = object.field_path(key);
    let raw = integer(&path, &val)?;
    let parsed = u32::try_from(raw)
        .map_err(|_| invalid(&path, "expected a positive 32-bit integer"))?;
    if parsed == 0 {
        return Err(invalid(&path, "expected a positive integer"));
    }
    Ok(Some(parsed))
}

pub(super) fn parse_vision_padding_override(
    settings: &mut JsonObject,
) -> Result<Option<(RawVisionPaddingOverride, String)>, ConfigError> {
    let Some(mut vp) = take_object(settings, "visionPadding")? else {
        return Ok(None);
    };
    let vp_path = vp.path().to_owned();
    let long_threshold_bytes = take_positive_u32_field(&mut vp, "longThresholdBytes")?;
    let long_min_bytes = take_positive_u32_field(&mut vp, "longMinBytes")?;
    let long_max_bytes = take_positive_u32_field(&mut vp, "longMaxBytes")?;
    let short_max_bytes = take_positive_u32_field(&mut vp, "shortMaxBytes")?;
    vp.finish()?;
    Ok(Some((
        RawVisionPaddingOverride {
            long_threshold_bytes,
            long_min_bytes,
            long_max_bytes,
            short_max_bytes,
        },
        vp_path,
    )))
}

pub(super) fn validate_vision_padding_plan(
    plan: VisionPaddingPlan,
    path: &str,
) -> Result<VisionPaddingPlan, ConfigError> {
    if plan.long_threshold_bytes == 0 || plan.short_max_bytes == 0 {
        return Err(invalid(
            path,
            "visionPadding byte limits must be positive integers",
        ));
    }
    if plan.long_min_bytes < plan.long_threshold_bytes {
        return Err(invalid(
            path,
            "visionPadding.longMinBytes must be >= longThresholdBytes",
        ));
    }
    if plan.long_max_bytes < plan.long_min_bytes {
        return Err(invalid(
            path,
            "visionPadding.longMaxBytes must be >= longMinBytes",
        ));
    }
    Ok(plan)
}

pub(super) fn resolve_vision_padding(
    base: Option<RawVisionPaddingOverride>,
    user: Option<RawVisionPaddingOverride>,
    path: &str,
) -> Result<VisionPaddingPlan, ConfigError> {
    let defaults = VisionPaddingPlan::default();
    let base = base.unwrap_or_default();
    let user = user.unwrap_or_default();
    let plan = VisionPaddingPlan {
        long_threshold_bytes: user
            .long_threshold_bytes
            .or(base.long_threshold_bytes)
            .unwrap_or(defaults.long_threshold_bytes),
        long_min_bytes: user
            .long_min_bytes
            .or(base.long_min_bytes)
            .unwrap_or(defaults.long_min_bytes),
        long_max_bytes: user
            .long_max_bytes
            .or(base.long_max_bytes)
            .unwrap_or(defaults.long_max_bytes),
        short_max_bytes: user
            .short_max_bytes
            .or(base.short_max_bytes)
            .unwrap_or(defaults.short_max_bytes),
    };
    validate_vision_padding_plan(plan, path)
}

fn optional_trojan_flow(object: &mut JsonObject) -> Result<(Option<VlessFlow>, String), ConfigError> {
    let flow_path = object.field_path("flow");
    let flow = optional_string(object, "flow")?
        .map(|val| match val.as_str() {
            "" => Ok(VlessFlow::None),
            "vision" => Ok(VlessFlow::Vision),
            _ => Err(invalid(&flow_path, "trojan flow must be \"\" or \"vision\"")),
        })
        .transpose()?;
    Ok((flow, flow_path))
}

fn validate_trojan_password_text(raw: &str, path: &str, msg: &'static str) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.bytes().all(|b| b.is_ascii_whitespace()) {
        return Err(invalid(path, msg));
    }
    Ok(())
}

/// Classic Shadowsocks AEAD cipher supported inside Trojan-Go `settings.shadowsocks`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum TrojanShadowsocksCipher {
    #[default]
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl TrojanShadowsocksCipher {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        }
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }
}

/// Validated `settings.shadowsocks` secondary AEAD encryption layer for Trojan.
#[derive(Clone, Eq, PartialEq)]
pub struct TrojanShadowsocksPlan {
    method: TrojanShadowsocksCipher,
    password: Zeroizing<Box<str>>,
}

impl TrojanShadowsocksPlan {
    #[must_use]
    pub const fn method(&self) -> TrojanShadowsocksCipher {
        self.method
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for TrojanShadowsocksPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanShadowsocksPlan")
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Dynamic user creation input for live Trojan API additions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrojanLiveUserInput<'a> {
    pub password: &'a str,
    pub name: &'a str,
    pub flow: Option<&'a str>,
    pub vision_padding: Option<VisionPaddingPlan>,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated Trojan inbound account ready for live API insertion.
#[derive(Clone, Eq, PartialEq)]
pub struct TrojanLiveUserValidated {
    pub password: Zeroizing<Box<str>>,
    pub password_sha224_hex: [u8; 56],
    pub vision_sync_marker: [u8; 16],
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub flow: VlessFlow,
    pub vision_padding: VisionPaddingPlan,
    pub control: NativeAccountControl,
}

impl fmt::Debug for TrojanLiveUserValidated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanLiveUserValidated")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("flow", &self.flow)
            .field("vision_padding", &self.vision_padding)
            .field("password", &"[REDACTED]")
            .field("vision_sync_marker", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validates a replacement password when patching a live Trojan user.
///
/// # Errors
/// Returns an error if empty, all-ASCII-whitespace, or colliding by 56-byte `SHA224(password)`.
pub fn validate_trojan_live_password(
    raw_password: &str,
    self_digest: Option<[u8; 56]>,
    existing_digests: &[[u8; 56]],
) -> Result<[u8; 56], String> {
    if raw_password.is_empty() || raw_password.bytes().all(|b| b.is_ascii_whitespace()) {
        return Err("Trojan password must be non-empty and not all ASCII whitespace".to_owned());
    }
    let digest = trojan_password_sha224_hex(raw_password);
    let collides = existing_digests
        .iter()
        .any(|other| *other == digest && Some(*other) != self_digest);
    if collides {
        return Err("duplicate Trojan password hash in inbound".to_owned());
    }
    Ok(digest)
}

/// Validates mutable live Trojan `flow` for PATCH/PUT.
///
/// # Errors
/// Returns an error if `flow_str` is invalid or requires an incompatible carrier.
pub fn validate_trojan_live_flow(
    flow_str: Option<&str>,
    allows_vision: bool,
) -> Result<Option<VlessFlow>, String> {
    match flow_str {
        None => Ok(None),
        Some("") => Ok(Some(VlessFlow::None)),
        Some("vision") => {
            if !allows_vision {
                return Err(
                    "Trojan flow \"vision\" requires pure TCP TLS (maxVersion 1.3) or REALITY without shadowsocks"
                        .to_owned(),
                );
            }
            Ok(Some(VlessFlow::Vision))
        }
        Some(_) => Err("trojan flow must be \"\" or \"vision\"".to_owned()),
    }
}

/// Validates one dynamically added Trojan user against startup password, collision, flow,
/// Vision padding, time-window, and policy rules.
///
/// # Errors
/// Returns an error string matching the API client error contract.
pub fn validate_trojan_live_user(
    input: &TrojanLiveUserInput<'_>,
    existing_digests: &[[u8; 56]],
    allows_vision: bool,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    connection_policy: &super::connection_policy::NativeConnectionPolicyPlan,
) -> Result<TrojanLiveUserValidated, String> {
    let password_sha224_hex = validate_trojan_live_password(input.password, None, existing_digests)?;
    if input.name.contains('\0') {
        return Err("Trojan user name cannot contain NUL bytes".to_owned());
    }
    let flow = match input.flow {
        None => default_flow.unwrap_or(VlessFlow::None),
        Some("") => VlessFlow::None,
        Some("vision") => VlessFlow::Vision,
        Some(_) => return Err("trojan flow must be \"\" or \"vision\"".to_owned()),
    };
    if flow != VlessFlow::None && !allows_vision {
        return Err(
            "Trojan flow \"vision\" requires pure TCP TLS (maxVersion 1.3) or REALITY without shadowsocks"
                .to_owned(),
        );
    }
    let vision_padding = if let Some(explicit) = input.vision_padding {
        if flow != VlessFlow::Vision {
            return Err("trojan visionPadding requires effective flow \"vision\"".to_owned());
        }
        validate_vision_padding_plan(explicit, "$.visionPadding")
            .map_err(|e| e.to_string())?
    } else if flow == VlessFlow::Vision {
        default_vision_padding
    } else {
        VisionPaddingPlan::default()
    };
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
    Ok(TrojanLiveUserValidated {
        password: Zeroizing::new(input.password.into()),
        password_sha224_hex,
        vision_sync_marker: trojan_vision_sync_marker(input.password),
        account_id: trojan_account_id(input.password),
        name: input.name.into(),
        flow,
        vision_padding,
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
    })
}

/// Validated account entry for `protocol: "trojan"` inbound.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeTrojanInboundUser {
    password: Zeroizing<Box<str>>,
    password_sha224_hex: [u8; 56],
    vision_sync_marker: [u8; 16],
    account_id: Box<str>,
    name: Box<str>,
    flow: VlessFlow,
    vision_padding: VisionPaddingPlan,
    control: NativeAccountControl,
}

impl fmt::Debug for NativeTrojanInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeTrojanInboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("flow", &self.flow)
            .field("vision_padding", &self.vision_padding)
            .field("password", &"[REDACTED]")
            .field("password_sha224_hex", &"[REDACTED]")
            .field("vision_sync_marker", &"[REDACTED]")
            .field("control", &self.control)
            .finish()
    }
}

impl NativeTrojanInboundUser {
    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn password_sha224_hex(&self) -> &[u8; 56] {
        &self.password_sha224_hex
    }

    #[must_use]
    pub const fn vision_sync_marker(&self) -> &[u8; 16] {
        &self.vision_sync_marker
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
    pub const fn flow(&self) -> VlessFlow {
        self.flow
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

/// Validated `protocol: "trojan"` native JSON inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTrojanInboundPlan {
    users: Box<[NativeTrojanInboundUser]>,
    shadowsocks: Option<TrojanShadowsocksPlan>,
    udp_relay: bool,
    udp_nat: super::tun::NativeTunUdpNatPlan,
    trojan_go_mux: bool,
    fallbacks: Box<[AnyTlsFallbackPlan]>,
    multiplex: Option<NativeInboundMultiplexPlan>,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    allows_vision: bool,
    unix_listen: Option<(Box<str>, Option<u32>)>,
}

impl NativeTrojanInboundPlan {
    #[must_use]
    pub fn users(&self) -> &[NativeTrojanInboundUser] {
        &self.users
    }

    #[must_use]
    pub const fn shadowsocks(&self) -> Option<&TrojanShadowsocksPlan> {
        self.shadowsocks.as_ref()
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
    pub const fn trojan_go_mux(&self) -> bool {
        self.trojan_go_mux
    }

    #[must_use]
    pub fn fallbacks(&self) -> &[AnyTlsFallbackPlan] {
        &self.fallbacks
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeInboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub const fn default_flow(&self) -> Option<VlessFlow> {
        self.default_flow
    }

    #[must_use]
    pub const fn default_vision_padding(&self) -> VisionPaddingPlan {
        self.default_vision_padding
    }

    #[must_use]
    pub const fn allows_vision(&self) -> bool {
        self.allows_vision
    }

    #[must_use]
    pub fn unix_listen(&self) -> Option<(&str, Option<u32>)> {
        self.unix_listen
            .as_ref()
            .map(|(path, mode)| (path.as_ref(), *mode))
    }

    pub(super) fn with_unix_listen(mut self, unix_listen: Option<(Box<str>, Option<u32>)>) -> Self {
        self.unix_listen = unix_listen;
        self
    }
}

/// Server endpoint of a native Trojan outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrojanServerEndpoint {
    Tcp { address: AddressPlan, port: u16 },
    Unix { path: Box<str> },
}

/// Validated `protocol: "trojan"` native JSON outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeTrojanOutboundPlan {
    endpoint: TrojanServerEndpoint,
    discovery: Option<crate::ServerDiscoveryPlan>,
    password: Zeroizing<Box<str>>,
    password_sha224_hex: [u8; 56],
    vision_sync_marker: [u8; 16],
    flow: VlessFlow,
    vision_padding: VisionPaddingPlan,
    shadowsocks: Option<TrojanShadowsocksPlan>,
    tcp_relay: bool,
    udp_relay: bool,
    udp_association_mode: super::tun::UdpAssociationMode,
    multiplex: Option<NativeOutboundMultiplexPlan>,
    xudp_mux: Option<VlessXudpMuxPlan>,
    physical_resolver: Option<DnsResolverId>,
    physical_sources: DirectDialSources,
}

impl fmt::Debug for NativeTrojanOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeTrojanOutboundPlan")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .field("password_sha224_hex", &"[REDACTED]")
            .field("vision_sync_marker", &"[REDACTED]")
            .field("flow", &self.flow)
            .field("vision_padding", &self.vision_padding)
            .field("shadowsocks", &self.shadowsocks)
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("multiplex", &self.multiplex)
            .field("xudp_mux", &self.xudp_mux)
            .field("physical_resolver", &self.physical_resolver)
            .field("physical_sources", &self.physical_sources)
            .finish_non_exhaustive()
    }
}

impl NativeTrojanOutboundPlan {
    #[must_use]
    pub const fn endpoint(&self) -> &TrojanServerEndpoint {
        &self.endpoint
    }

    #[must_use]
    pub fn tcp_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        match &self.endpoint {
            TrojanServerEndpoint::Tcp { address, port } => Some((address, *port)),
            TrojanServerEndpoint::Unix { .. } => None,
        }
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        match &self.endpoint {
            TrojanServerEndpoint::Unix { path } => Some(path.as_ref()),
            TrojanServerEndpoint::Tcp { .. } => None,
        }
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.discovery.as_ref()
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn password_sha224_hex(&self) -> &[u8; 56] {
        &self.password_sha224_hex
    }

    #[must_use]
    pub const fn vision_sync_marker(&self) -> &[u8; 16] {
        &self.vision_sync_marker
    }

    #[must_use]
    pub const fn flow(&self) -> VlessFlow {
        self.flow
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    #[must_use]
    pub const fn shadowsocks(&self) -> Option<&TrojanShadowsocksPlan> {
        self.shadowsocks.as_ref()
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
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeOutboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub const fn xudp_mux(&self) -> Option<&VlessXudpMuxPlan> {
        self.xudp_mux.as_ref()
    }

    #[must_use]
    pub const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    #[must_use]
    pub const fn physical_sources(&self) -> DirectDialSources {
        self.physical_sources
    }

    pub(crate) const fn with_physical_dial(
        mut self,
        resolver: Option<DnsResolverId>,
        sources: DirectDialSources,
    ) -> Self {
        self.physical_resolver = resolver;
        self.physical_sources = sources;
        self
    }
}

fn reject_forbidden_trojan_fields(object: &JsonObject) -> Result<(), ConfigError> {
    for (field, err) in [
        (
            "passwordHash",
            "trojan does not accept raw passwordHash; configure plaintext password",
        ),
        (
            "udpEncoding",
            "trojan uses native 0x03 UDP framing and does not support udpEncoding",
        ),
        (
            "packetEncoding",
            "trojan uses native 0x03 UDP framing and does not support packetEncoding",
        ),
    ] {
        if object.get_exact(field).is_some() {
            return Err(invalid(object.field_path(field), err));
        }
    }
    Ok(())
}

fn reject_none_security_extras(object: &JsonObject) -> Result<(), ConfigError> {
    let Some(sec_val) = object.get_exact("security") else {
        return Ok(());
    };
    let Some(sec_map) = sec_val.as_object() else {
        return Ok(());
    };
    let effective_none = match sec_map.get("type") {
        None => true,
        Some(value) => value.as_str() == Some("none"),
    };
    if effective_none {
        let sec_path = object.field_path("security");
        if sec_map.get("handshakeTimeoutSecs").is_some() {
            return Err(invalid(
                format!("{sec_path}.handshakeTimeoutSecs"),
                "handshakeTimeoutSecs is forbidden when security.type is \"none\"",
            ));
        }
        if sec_map.get("settings").is_some() {
            return Err(invalid(
                format!("{sec_path}.settings"),
                "security.settings is forbidden when security.type is \"none\"",
            ));
        }
    }
    Ok(())
}

fn parse_shadowsocks(settings: &mut JsonObject) -> Result<Option<TrojanShadowsocksPlan>, ConfigError> {
    let Some(mut ss) = take_object(settings, "shadowsocks")? else {
        return Ok(None);
    };
    let method_path = ss.field_path("method");
    let method = match optional_string(&mut ss, "method")? {
        None => TrojanShadowsocksCipher::Aes128Gcm,
        Some(val) => match val.as_str() {
            "aes-128-gcm" => TrojanShadowsocksCipher::Aes128Gcm,
            "aes-256-gcm" => TrojanShadowsocksCipher::Aes256Gcm,
            "chacha20-ietf-poly1305" => TrojanShadowsocksCipher::ChaCha20Poly1305,
            "chacha20-poly1305" => {
                return Err(invalid(
                    &method_path,
                    "trojan shadowsocks method must use canonical SIP004 name \"chacha20-ietf-poly1305\" (\"chacha20-poly1305\" is rejected)",
                ));
            }
            _ => {
                return Err(invalid(
                    &method_path,
                    "trojan shadowsocks method must be \"aes-128-gcm\", \"aes-256-gcm\", or \"chacha20-ietf-poly1305\"",
                ));
            }
        },
    };
    let pw_path = ss.field_path("password");
    let password = take_exact_string(&mut ss, "password")?
        .ok_or_else(|| missing(&ss, "password"))?;
    validate_trojan_password_text(
        &password,
        &pw_path,
        "Trojan shadowsocks password must be non-empty and not all ASCII whitespace",
    )?;
    ss.finish()?;
    Ok(Some(TrojanShadowsocksPlan {
        method,
        password: Zeroizing::new(password.into_boxed_str()),
    }))
}

struct ParsedInboundUsers {
    users: Box<[NativeTrojanInboundUser]>,
    vision_path: Option<String>,
}

fn parse_inbound_users(
    settings: &mut JsonObject,
    fallback_warn_path: &str,
    default_flow: Option<VlessFlow>,
    default_vision_padding: Option<RawVisionPaddingOverride>,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedInboundUsers, ConfigError> {
    let users_path = settings.field_path("users");
    let has_users_key = settings.get_exact("users").is_some();
    let raw_users = if has_users_key {
        take_array(settings, "users")?
    } else {
        Vec::new()
    };

    let mut users = Vec::with_capacity(raw_users.len());
    let mut seen_digests = HashSet::with_capacity(raw_users.len());
    let mut first_vision_path = None;
    for (idx, item) in raw_users.into_iter().enumerate() {
        let user_path = format!("{users_path}[{idx}]");
        let mut user = JsonObject::from_value(item, user_path)?;
        reject_forbidden_trojan_fields(&user)?;
        let pw_path = user.field_path("password");
        let raw_pw = take_exact_string(&mut user, "password")?
            .ok_or_else(|| missing(&user, "password"))?;
        validate_trojan_password_text(
            &raw_pw,
            &pw_path,
            "Trojan password must be non-empty and not all ASCII whitespace",
        )?;
        let digest = trojan_password_sha224_hex(&raw_pw);
        if !seen_digests.insert(digest) {
            return Err(invalid(
                &pw_path,
                "duplicate Trojan password hash in inbound settings.users",
            ));
        }
        let name_path = user.field_path("name");
        let name = take_exact_string(&mut user, "name")?.unwrap_or_default();
        if name.contains('\0') {
            return Err(invalid(&name_path, "Trojan user name cannot contain NUL"));
        }
        let (explicit_flow, flow_path) = optional_trojan_flow(&mut user)?;
        let flow = explicit_flow.or(default_flow).unwrap_or(VlessFlow::None);
        if flow == VlessFlow::Vision && first_vision_path.is_none() {
            first_vision_path = Some(flow_path);
        }
        let user_vp = parse_vision_padding_override(&mut user)?;
        let vision_padding = if flow == VlessFlow::Vision {
            let err_path = user_vp
                .as_ref()
                .map_or_else(|| user.field_path("visionPadding"), |(_, p)| p.clone());
            resolve_vision_padding(
                default_vision_padding,
                user_vp.map(|(ov, _)| ov),
                &err_path,
            )?
        } else if let Some((_, vp_path)) = user_vp {
            return Err(invalid(
                &vp_path,
                "users[].visionPadding requires effective flow \"vision\"",
            ));
        } else {
            VisionPaddingPlan::default()
        };
        let control = parse_account_control(&mut user, policy_refs, startup_now_ms, warnings)?;
        user.finish()?;
        let account_id = trojan_account_id(&raw_pw);
        let vision_sync_marker = trojan_vision_sync_marker(&raw_pw);
        users.push(NativeTrojanInboundUser {
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            password_sha224_hex: digest,
            vision_sync_marker,
            account_id,
            name: name.into_boxed_str(),
            flow,
            vision_padding,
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
            message: "trojan inbound has no configured users; all connections will fail authentication until users are added via configuration or API".into(),
        });
    }

    Ok(ParsedInboundUsers {
        users: users.into_boxed_slice(),
        vision_path: first_vision_path,
    })
}

fn parse_inbound_fallbacks(
    settings: &mut JsonObject,
    tun_platform: TunHostPlatform,
) -> Result<(Box<[AnyTlsFallbackPlan]>, String), ConfigError> {
    parse_inbound_fallbacks_with_label(settings, tun_platform, "Trojan")
}

#[allow(
    clippy::too_many_lines,
    reason = "native Trojan inbound parser validates users, Vision padding, Shadowsocks wrapper, fallbacks, transport, and security in one pass"
)]
pub(super) fn parse_inbound(
    inbound: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<(NativeTrojanInboundPlan, StreamPlan), ConfigError> {
    let super::inbounds::InboundProtocolCtx {
        certificates,
        policy_refs,
        limits,
        general_quic,
        startup_now_ms,
        tun_platform,
        default_udp_nat,
        warnings,
    } = ctx;
    let limits = *limits;
    let general_quic = *general_quic;
    let startup_now_ms = *startup_now_ms;
    let tun_platform = *tun_platform;
    let default_udp_nat = *default_udp_nat;
    reject_none_security_extras(inbound)?;
    let stream = super::transport::parse(
        inbound,
        Role::Server,
        certificates,
        limits,
        general_quic,
        None,
        warnings,
    )?;
    let (multiplex, mpx_enabled_path) = parse_inbound_multiplex(inbound, tun_platform, warnings)?;

    let settings_explicit = inbound.get_exact("settings").is_some();
    let mut settings = take_object(inbound, "settings")?
        .unwrap_or_else(|| super::empty_object(inbound.field_path("settings")));
    reject_forbidden_trojan_fields(&settings)?;
    let warn_path = if settings_explicit {
        settings.path().to_owned()
    } else {
        inbound.path().to_owned()
    };

    let (default_flow, default_flow_path) = optional_trojan_flow(&mut settings)?;
    let default_vp = parse_vision_padding_override(&mut settings)?;
    let default_vision_padding = if let Some((ov, ref vp_path)) = default_vp {
        if default_flow != Some(VlessFlow::Vision) {
            return Err(invalid(
                vp_path,
                "settings.visionPadding requires settings.flow to be \"vision\"",
            ));
        }
        resolve_vision_padding(Some(ov), None, vp_path)?
    } else {
        VisionPaddingPlan::default()
    };

    let parsed_users = parse_inbound_users(
        &mut settings,
        &warn_path,
        default_flow,
        default_vp.map(|(ov, _)| ov),
        policy_refs,
        startup_now_ms,
        warnings,
    )?;
    let shadowsocks_path = settings.field_path("shadowsocks");
    let shadowsocks = parse_shadowsocks(&mut settings)?;
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let udp_nat = super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "Trojan settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    let trojan_go_mux_path = settings.field_path("trojanGoMux");
    let explicit_trojan_go_mux = settings.get_exact("trojanGoMux").is_some();
    let trojan_go_mux = optional_bool(&mut settings, "trojanGoMux")?.unwrap_or(true);
    let (fallbacks, fb_path) = parse_inbound_fallbacks(&mut settings, tun_platform)?;
    settings.finish()?;

    let security_allows_tls13_or_reality = match stream.security() {
        StreamSecurityPlan::None => false,
        StreamSecurityPlan::Reality(_) => true,
        StreamSecurityPlan::Tls(tls) => tls
            .raw_server()
            .is_none_or(|server| server.options().versions != TlsVersions::Tls12),
    };
    let allows_vision = shadowsocks.is_none()
        && stream.network() == StreamNetwork::Tcp
        && stream.tcp_header().is_none()
        && security_allows_tls13_or_reality;

    let vision_err_path = if default_flow == Some(VlessFlow::Vision) {
        Some(default_flow_path.as_str())
    } else {
        parsed_users.vision_path.as_deref()
    };
    if let Some(vision_path) = vision_err_path {
        if shadowsocks.is_some() {
            return Err(invalid(
                &shadowsocks_path,
                "trojan flow \"vision\" cannot be combined with settings.shadowsocks",
            ));
        }
        if stream.network() != StreamNetwork::Tcp || stream.tcp_header().is_some() {
            return Err(invalid(
                vision_path,
                "trojan flow \"vision\" requires pure tcp transport",
            ));
        }
        match stream.security() {
            StreamSecurityPlan::None => {
                return Err(invalid(
                    vision_path,
                    "trojan flow \"vision\" requires TLS (maxVersion 1.3) or REALITY",
                ));
            }
            StreamSecurityPlan::Tls(_) if !security_allows_tls13_or_reality => {
                return Err(invalid(
                    vision_path,
                    "trojan flow \"vision\" requires TLS maxVersion \"1.3\"",
                ));
            }
            StreamSecurityPlan::Tls(_) | StreamSecurityPlan::Reality(_) => {}
        }
    }

    let enabled_users: Vec<_> = parsed_users
        .users
        .iter()
        .filter(|user| user.control.enabled)
        .collect();
    let all_active_vision = (!enabled_users.is_empty()
        && enabled_users
            .iter()
            .all(|user| user.flow == VlessFlow::Vision))
        || (parsed_users.users.is_empty() && default_flow == Some(VlessFlow::Vision));
    if all_active_vision {
        if multiplex.as_ref().is_some_and(|m| m.enabled) {
            warnings.push(ConfigWarning {
                path: mpx_enabled_path,
                message: "enabling multiplex when all active accounts use flow \"vision\" has no benefit".into(),
            });
        }
        if explicit_trojan_go_mux && trojan_go_mux {
            warnings.push(ConfigWarning {
                path: trojan_go_mux_path,
                message: "enabling trojanGoMux when all active accounts use flow \"vision\" has no benefit".into(),
            });
        }
    }

    if !fallbacks.is_empty() {
        if stream.network() != StreamNetwork::Tcp || stream.tcp_header().is_some() {
            return Err(invalid(
                &fb_path,
                "trojan fallbacks[] is only supported with pure tcp transport",
            ));
        }
        if shadowsocks.is_some() {
            return Err(invalid(
                &fb_path,
                "trojan fallbacks[] cannot be combined with settings.shadowsocks",
            ));
        }
    }
    if default_flow == Some(VlessFlow::Vision)
        || parsed_users
            .users
            .iter()
            .any(|user| user.flow == VlessFlow::Vision)
    {
        warn_pq_vision_bypass(
            stream.security(),
            inbound.field_path("security.settings.keyExchangeGroups"),
            warnings,
        );
    }

    Ok((
        NativeTrojanInboundPlan {
            users: parsed_users.users,
            shadowsocks,
            udp_relay,
            udp_nat,
            trojan_go_mux,
            fallbacks,
            multiplex,
            default_flow,
            default_vision_padding,
            allows_vision,
            unix_listen: None,
        },
        stream,
    ))
}

struct ParsedOutboundSettings {
    password: Zeroizing<Box<str>>,
    password_sha224_hex: [u8; 56],
    vision_sync_marker: [u8; 16],
    flow: VlessFlow,
    flow_path: String,
    vision_padding: VisionPaddingPlan,
    shadowsocks: Option<TrojanShadowsocksPlan>,
    shadowsocks_path: String,
    tcp_relay: bool,
    udp_relay: bool,
    udp_association_mode: super::tun::UdpAssociationMode,
    xudp_mux: Option<VlessXudpMuxPlan>,
}

fn parse_outbound_settings(
    mut settings: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedOutboundSettings, ConfigError> {
    let settings_path = settings.path().to_owned();
    reject_forbidden_trojan_fields(&settings)?;
    let pw_path = settings.field_path("password");
    let raw_pw = take_exact_string(&mut settings, "password")?
        .ok_or_else(|| missing(&settings, "password"))?;
    validate_trojan_password_text(
        &raw_pw,
        &pw_path,
        "Trojan password must be non-empty and not all ASCII whitespace",
    )?;
    let password_sha224_hex = trojan_password_sha224_hex(&raw_pw);
    let vision_sync_marker = trojan_vision_sync_marker(&raw_pw);
    let (explicit_flow, flow_path) = optional_trojan_flow(&mut settings)?;
    let flow = explicit_flow.unwrap_or(VlessFlow::None);
    let vp_ov = parse_vision_padding_override(&mut settings)?;
    let vision_padding = if let Some((ov, vp_path)) = vp_ov {
        if flow != VlessFlow::Vision {
            return Err(invalid(
                &vp_path,
                "trojan visionPadding requires flow \"vision\"",
            ));
        }
        resolve_vision_padding(Some(ov), None, &vp_path)?
    } else {
        VisionPaddingPlan::default()
    };
    let shadowsocks_path = settings.field_path("shadowsocks");
    let shadowsocks = parse_shadowsocks(&mut settings)?;
    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let xudp_mux_path = settings.field_path("xudpMux");
    if settings.get_exact("xudpMux").is_some() && flow != VlessFlow::Vision {
        return Err(invalid(
            &xudp_mux_path,
            "trojan xudpMux is only supported with flow \"vision\"",
        ));
    }
    let xudp_mux = parse_xudp_mux(&mut settings, false, warnings)?;
    if xudp_mux.as_ref().is_some_and(|m| m.enabled) && !udp_relay {
        return Err(invalid(
            &xudp_mux_path,
            "trojan xudpMux requires udpRelay: true",
        ));
    }
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;
    settings.finish()?;
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings_path,
            "trojan outbound cannot disable both tcpRelay and udpRelay",
        ));
    }
    Ok(ParsedOutboundSettings {
        password: Zeroizing::new(raw_pw.into_boxed_str()),
        password_sha224_hex,
        vision_sync_marker,
        flow,
        flow_path,
        vision_padding,
        shadowsocks,
        shadowsocks_path,
        tcp_relay,
        udp_relay,
        udp_association_mode,
        xudp_mux,
    })
}

fn parse_outbound_endpoint(
    object: &mut JsonObject,
    hopping_peek: Option<&super::quic::HoppingPeek>,
    tun_platform: TunHostPlatform,
) -> Result<(TrojanServerEndpoint, Option<crate::ServerDiscoveryPlan>, Option<String>), ConfigError> {
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        hopping_peek,
        tun_platform,
    )?;
    let (ep, discovery) = match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Unix { path, .. } => {
            (TrojanServerEndpoint::Unix { path }, None)
        }
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => (TrojanServerEndpoint::Tcp { address, port }, discovery),
    };
    Ok((ep, discovery, parsed.address_path))
}

#[allow(
    clippy::too_many_lines,
    reason = "native Trojan outbound parser validates endpoint, Vision/Shadowsocks settings, transport, multiplex, and security in one pass"
)]
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    mut dial: super::xhttp_download::Dial<'_>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeTrojanOutboundPlan, StreamPlan), ConfigError> {
    if object.get_exact("security").is_none() {
        return Err(missing(object, "security"));
    }
    if object
        .get_exact("security")
        .and_then(Value::as_object)
        .is_some_and(|sec| !sec.contains_key("type"))
    {
        return Err(invalid(
            format!("{}.type", object.field_path("security")),
            "trojan outbound requires explicit security.type",
        ));
    }
    reject_none_security_extras(object)?;
    let hopping_peek = super::quic::peek_xhttp_hopping(object)?;
    let (endpoint, discovery, tcp_address_path) =
        parse_outbound_endpoint(object, hopping_peek.as_ref(), tun_platform)?;
    dial.parent_unix_path = match &endpoint {
        TrojanServerEndpoint::Unix { path } => Some(path.clone()),
        TrojanServerEndpoint::Tcp { .. } => None,
    };
    dial.parent_discovery.clone_from(&discovery);

    let has_detour = dial.parent_options.detour.is_some();
    let sec_type = object
        .get_exact("security")
        .and_then(|sec| sec.get("type"))
        .and_then(Value::as_str);
    let sec_settings = object
        .get_exact("security")
        .and_then(|sec| sec.get("settings"));
    let has_explicit_server_name = sec_settings
        .and_then(|st| st.get("serverName"))
        .is_some();
    let has_verify_server_names = sec_settings
        .and_then(|st| st.get("verifyServerNames"))
        .is_some();
    let is_insecure = sec_settings
        .and_then(|st| st.get("insecure"))
        .and_then(Value::as_bool)
        == Some(true);

    if hopping_peek.as_ref().is_some_and(|p| p.first_ip.is_some())
        && sec_type == Some("tls")
        && !has_explicit_server_name
        && !has_verify_server_names
        && !is_insecure
    {
        return Err(invalid(
            format!("{}.settings.serverName", object.field_path("security")),
            "hopping.ips with insecure: false requires security.settings.serverName or verifyServerNames",
        ));
    }

    let raw_tls_min_version = object
        .get_exact("security")
        .and_then(|sec| sec.get("settings"))
        .and_then(|st| st.get("minVersion"))
        .cloned();
    let raw_tls_max_version = object
        .get_exact("security")
        .and_then(|sec| sec.get("settings"))
        .and_then(|st| st.get("maxVersion"))
        .cloned();
    let tls_min_path = format!("{}.settings.minVersion", object.field_path("security"));
    let tls_max_path = format!("{}.settings.maxVersion", object.field_path("security"));

    let (role_addr, role_port) = match &endpoint {
        TrojanServerEndpoint::Tcp { address, port } => (address.clone(), *port),
        TrojanServerEndpoint::Unix { .. } => {
            (AddressPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
        }
    };
    let mut stream = super::transport::parse_with_default_tcp_client_alpn(
        object,
        Role::Client(&role_addr, role_port),
        certificates,
        super::transport::TransportDefaults {
            limits,
            general_quic,
            default_tcp_client_alpn: true,
        },
        Some(dial),
        warnings,
    )?;

    let multiplex_obj = take_object(object, "multiplex")?;
    let settings_obj = take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let mut settings = parse_outbound_settings(settings_obj, warnings)?;
    let multiplex = parse_outbound_multiplex(
        multiplex_obj,
        &super::vless::OutboundMultiplexContext {
            flow: settings.flow,
            is_reverse_bound: false,
            stream: &stream,
            explicit_udp_encoding: false,
            udp_encoding_path: "",
            general_limits: limits,
            tun_platform,
        },
        &mut settings.xudp_mux,
        warnings,
    )?;

    if settings.flow == VlessFlow::Vision {
        if settings.shadowsocks.is_some() {
            return Err(invalid(
                &settings.shadowsocks_path,
                "trojan flow \"vision\" cannot be combined with settings.shadowsocks",
            ));
        }
        if stream.network() != StreamNetwork::Tcp || stream.tcp_header().is_some() {
            return Err(invalid(
                &settings.flow_path,
                "trojan flow \"vision\" requires pure tcp transport",
            ));
        }
        match stream.security_mut() {
            StreamSecurityPlan::None => {
                return Err(invalid(
                    &settings.flow_path,
                    "trojan flow \"vision\" requires TLS 1.3 or REALITY",
                ));
            }
            StreamSecurityPlan::Tls(tls) => {
                if let Some(min_val) = raw_tls_min_version.as_ref()
                    && min_val.as_str() != Some("1.3")
                {
                    return Err(invalid(
                        &tls_min_path,
                        "trojan flow \"vision\" requires TLS minVersion \"1.3\"",
                    ));
                }
                if let Some(max_val) = raw_tls_max_version.as_ref()
                    && max_val.as_str() != Some("1.3")
                {
                    return Err(invalid(
                        &tls_max_path,
                        "trojan flow \"vision\" requires TLS maxVersion \"1.3\"",
                    ));
                }
                // Auto-derive TLS 1.3 when minVersion/maxVersion are omitted.
                tls.set_raw_versions(TlsVersions::Tls13);
            }
            StreamSecurityPlan::Reality(_) => {}
        }
        warn_pq_vision_bypass(
            stream.security(),
            object.field_path("security.settings.keyExchangeGroups"),
            warnings,
        );
    }

    if let (
        TrojanServerEndpoint::Tcp { address, .. },
        Some(addr_path),
    ) = (&endpoint, tcp_address_path)
        && matches!(stream.security(), StreamSecurityPlan::None)
        && needs_plaintext_warning(address)
    {
        if settings.shadowsocks.is_none() {
            if !has_detour {
                warnings.push(ConfigWarning {
                    path: addr_path,
                    message: "high severity (L17-01): trojan outbound has no transport encryption (security \"none\") and no shadowsocks on connection to this potentially public server".into(),
                });
            }
        } else {
            warnings.push(ConfigWarning {
                path: addr_path,
                message: "medium severity: trojan outbound uses security \"none\" with shadowsocks; AEAD protects payload but lacks TLS forward secrecy (PFS) and traffic obfuscation on connection to this potentially public server".into(),
            });
        }
    }

    Ok((
        NativeTrojanOutboundPlan {
            endpoint,
            discovery,
            password: settings.password,
            password_sha224_hex: settings.password_sha224_hex,
            vision_sync_marker: settings.vision_sync_marker,
            flow: settings.flow,
            vision_padding: settings.vision_padding,
            shadowsocks: settings.shadowsocks,
            tcp_relay: settings.tcp_relay,
            udp_relay: settings.udp_relay,
            udp_association_mode: settings.udp_association_mode,
            multiplex,
            xudp_mux: settings.xudp_mux,
            physical_resolver: None,
            physical_sources: DirectDialSources::default(),
        },
        stream,
    ))
}
