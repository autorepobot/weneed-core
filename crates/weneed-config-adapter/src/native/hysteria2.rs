// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON Hysteria 2 inbound and outbound parsers and shared validation.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, NativeConnectionPolicyPlan, PolicyReferences, parse_account_control,
    take_positive_timeout,
};
use super::quic::{
    NativeQuicCongestion, NativeQuicHoppingPlan, NativeQuicWindowPlan, QuicNodeSpec,
    chrome_parrot_overridden_warning_message, detect_chrome_parrot_overridden_quic_mask,
    parse_congestion, parse_hopping, parse_initial_packet_size, parse_node_gso, parse_windows,
    peek_hopping_value, take_idle_timeout,
};
use super::rules::remote::{
    ClientTlsParseOptions, ClientTlsPolicyFlags, NativeRemoteTlsPlan, RemoteOrigin,
    parse_client_tls_with_options, parse_http_url_basic,
};
use super::security::{parse_server_tls_common_extras, server_entries};
use super::tun::TunHostPlatform;
use super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required,
    required_string, sha256_bytes, take_array, take_object, wrong_type,
};
use crate::config::GeneralLimits;
use crate::handler::DirectDialSources;
use crate::json::{JsonObject, field_path};
use crate::ws::{is_protected_header, is_token};
use crate::{
    AddressPlan, BrowserFingerprint, ConfigError, ConfigWarning, NativeQuicGeneralPlan,
    RawTlsOptions, RawTlsServerPlan, TlsVersions,
};


mod realm;

pub use realm::{
    Hysteria2RealmIpMode, Hysteria2RealmPortMappingPlan, Hysteria2RealmStunServer,
    NativeHysteria2RealmPlan,
};
pub(super) use realm::{resolve_realm_detours, validate_realm_post_compile};
use realm::parse_hysteria2_realm;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HY2_BYTES_PER_MBPS: u64 = 125_000;
const MIN_OBFS_PASSWORD_BYTES: usize = 4;
const GECKO_DEFAULT_MIN_PACKET: u16 = 512;
const GECKO_DEFAULT_MAX_PACKET: u16 = 1200;
const GECKO_MAX_PACKET_SIZE: u16 = 2048;
const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 60;
const MIN_UDP_IDLE_TIMEOUT_SECS: u64 = 2;
const MAX_UDP_IDLE_TIMEOUT_SECS: u64 = 600;
const DEFAULT_MAX_INCOMING_STREAMS: u32 = 1024;
const MIN_MAX_INCOMING_STREAMS: u32 = 8;
const DEFAULT_KEEP_ALIVE_SECS: u32 = 10;
const MIN_UDP_PAYLOAD_BYTES: u16 = 256;
const MAX_MASQ_HEADER_BYTES: usize = 16 * 1024;

/// Converts `Mbps` (`1 Mbps = 125_000 B/s`) safely into bytes per second.
#[must_use]
pub const fn mbps_to_bps(mbps: u64) -> u64 {
    mbps.saturating_mul(HY2_BYTES_PER_MBPS)
}

/// Derives domain-separated non-credential Hysteria 2 `accountId`:
/// `hysteria2:<SHA256("weneed-account-id:hysteria2:" + password)_hex_12>`.
#[must_use]
pub fn hysteria2_account_id(password: &str) -> Box<str> {
    let mut material = Zeroizing::new(Vec::with_capacity(28 + password.len()));
    material.extend_from_slice(b"weneed-account-id:hysteria2:");
    material.extend_from_slice(password.as_bytes());
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(10 + 12);
    out.push_str("hysteria2:");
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

/// Validates Hysteria 2 `password` per `Hysteria-Auth` header visible ASCII `0x21..=0x7E`.
pub(super) fn validate_visible_header_secret(
    raw: &str,
    path: &str,
    label: &str,
) -> Result<(), ConfigError> {
    if raw.is_empty() || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(invalid(
            path,
            match label {
                "token" => {
                    "token must be non-empty visible ASCII (0x21..=0x7E) without whitespace or control characters"
                }
                _ => {
                    "password must be non-empty visible ASCII (0x21..=0x7E) without whitespace or control characters"
                }
            },
        ));
    }
    Ok(())
}

/// Outer UDP packet obfuscation configuration (`none`, `salamander`, or `gecko`).
#[derive(Clone, Default, Eq, PartialEq)]
pub enum Hysteria2Obfs {
    #[default]
    None,
    Salamander {
        password: Zeroizing<Box<str>>,
    },
    Gecko {
        password: Zeroizing<Box<str>>,
        min_packet_size: u16,
        max_packet_size: u16,
    },
}

impl fmt::Debug for Hysteria2Obfs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("Hysteria2Obfs::None"),
            Self::Salamander { .. } => formatter
                .debug_struct("Hysteria2Obfs::Salamander")
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => formatter
                .debug_struct("Hysteria2Obfs::Gecko")
                .field("password", &"[REDACTED]")
                .field("min_packet_size", min_packet_size)
                .field("max_packet_size", max_packet_size)
                .finish(),
        }
    }
}

/// Validated reverse-proxy payload for [`Hysteria2Masquerade::Proxy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hysteria2MasqueradeProxyPlan {
    pub target: Hysteria2MasqueradeProxyTarget,
    pub rewrite_host: bool,
    pub x_forwarded: bool,
    pub tls: Option<NativeRemoteTlsPlan>,
}

/// Validated `masquerade` configuration for unauthenticated Hysteria 2 HTTP/3 requests.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Hysteria2Masquerade {
    #[default]
    NotFound,
    File {
        directory: PathBuf,
    },
    Proxy(Box<Hysteria2MasqueradeProxyPlan>),
    String {
        status_code: u16,
        headers: BTreeMap<String, Box<[String]>>,
        content: Box<str>,
    },
}

/// Reverse proxy upstream destination for `masquerade.type == "proxy"`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Hysteria2MasqueradeProxyTarget {
    Url {
        canonical_url: Box<str>,
        origin: RemoteOrigin,
    },
    Unix {
        path: Box<str>,
    },
}

/// Node-level `settings.quic` parameters for `hysteria2` inbound/outbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hysteria2QuicPlan {
    pub max_idle_timeout_secs: NonZeroU32,
    /// Omission enables demand-based protection. An explicit zero disables it.
    pub configured_keep_alive_secs: Option<u32>,
    pub max_incoming_streams: u32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub disable_stateless_reset: bool,
    pub gso: bool,
}

const DEFAULT_HY2_IDLE_TIMEOUT_SECS: NonZeroU32 = NonZeroU32::MIN.saturating_add(29);

impl Hysteria2QuicPlan {
    #[must_use]
    pub fn keep_alive_secs(self) -> u32 {
        self.configured_keep_alive_secs.unwrap_or(DEFAULT_KEEP_ALIVE_SECS)
    }
}

impl Default for Hysteria2QuicPlan {
    fn default() -> Self {
        Self {
            max_idle_timeout_secs: DEFAULT_HY2_IDLE_TIMEOUT_SECS,
            configured_keep_alive_secs: None,
            max_incoming_streams: DEFAULT_MAX_INCOMING_STREAMS,
            windows: NativeQuicWindowPlan::default(),
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            disable_stateless_reset: false,
            gso: true,
        }
    }
}

/// Validated `hysteria2` inbound user account.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeHysteria2InboundUser {
    name: Box<str>,
    password: Zeroizing<Box<str>>,
    account_id: Box<str>,
    control: NativeAccountControl,
}

impl NativeHysteria2InboundUser {
    #[must_use]
    pub fn from_validated(validated: Hysteria2LiveUserValidated) -> Self {
        Self {
            name: validated.name,
            password: validated.password,
            account_id: validated.account_id,
            control: validated.control,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeHysteria2InboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeHysteria2InboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Raw API input for adding one Hysteria 2 inbound account at runtime (`general.api`).
#[derive(Clone, Copy)]
pub struct Hysteria2LiveUserInput<'a> {
    pub name: &'a str,
    pub password: &'a str,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated Hysteria 2 inbound account ready for live API insertion.
#[derive(Clone, Eq, PartialEq)]
pub struct Hysteria2LiveUserValidated {
    pub name: Box<str>,
    pub password: Zeroizing<Box<str>>,
    pub account_id: Box<str>,
    pub control: NativeAccountControl,
}

impl fmt::Debug for Hysteria2LiveUserValidated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2LiveUserValidated")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validates a replacement password when patching a live Hysteria 2 user.
///
/// # Errors
/// Returns an error if invalid visible ASCII `0x21..=0x7E` or colliding with another user.
pub fn validate_hysteria2_live_password(
    raw_password: &str,
    self_account_id: Option<&str>,
    existing_account_ids: &[Box<str>],
) -> Result<Box<str>, String> {
    if raw_password.is_empty() || !raw_password.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("Hysteria 2 password must be non-empty visible ASCII 0x21..=0x7E".to_owned());
    }
    let id = hysteria2_account_id(raw_password);
    if existing_account_ids
        .iter()
        .any(|other| other.as_ref() == id.as_ref() && self_account_id != Some(other.as_ref()))
    {
        return Err("duplicate Hysteria 2 password in inbound".to_owned());
    }
    Ok(id)
}

/// Validates one dynamically added Hysteria 2 user against naming, password, time-window,
/// and policy rules.
///
/// # Errors
/// Returns a concise redacted error string if validation fails.
pub fn validate_hysteria2_live_user(
    input: &Hysteria2LiveUserInput<'_>,
    existing_names: &[Box<str>],
    existing_account_ids: &[Box<str>],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<Hysteria2LiveUserValidated, String> {
    if input.name.is_empty() || input.name.contains('\0') {
        return Err("Hysteria 2 user name must be non-empty and free of NUL bytes".to_owned());
    }
    if existing_names.iter().any(|existing| existing.as_ref() == input.name) {
        return Err("duplicate Hysteria 2 user name in inbound".to_owned());
    }
    let account_id =
        validate_hysteria2_live_password(input.password, None, existing_account_ids)?;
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
    Ok(Hysteria2LiveUserValidated {
        name: input.name.into(),
        password: Zeroizing::new(input.password.into()),
        account_id,
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NativeHysteria2InboundInner {
    users: Box<[NativeHysteria2InboundUser]>,
    up_mbps: u64,
    down_mbps: u64,
    disable_loss_compensation: bool,
    ignore_client_bandwidth: bool,
    congestion: NativeQuicCongestion,
    obfs: Hysteria2Obfs,
    udp_relay: bool,
    udp_idle_timeout_secs: u64,
    explicit_udp_idle_timeout_secs: Option<u64>,
    masquerade: Hysteria2Masquerade,
    quic: Hysteria2QuicPlan,
    tls: RawTlsServerPlan,
    handshake_timeout_secs: Option<u64>,
    realm: Option<NativeHysteria2RealmPlan>,
}

/// Validated `protocol: "hysteria2"` inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeHysteria2InboundPlan {
    udp_nat: super::tun::NativeTunUdpNatPlan,
    inner: Box<NativeHysteria2InboundInner>,
}

impl NativeHysteria2InboundPlan {
    #[must_use]
    pub fn users(&self) -> &[NativeHysteria2InboundUser] {
        &self.inner.users
    }

    #[must_use]
    pub fn up_mbps(&self) -> u64 {
        self.inner.up_mbps
    }

    #[must_use]
    pub fn down_mbps(&self) -> u64 {
        self.inner.down_mbps
    }

    #[must_use]
    pub fn disable_loss_compensation(&self) -> bool {
        self.inner.disable_loss_compensation
    }

    #[must_use]
    pub fn ignore_client_bandwidth(&self) -> bool {
        self.inner.ignore_client_bandwidth
    }

    #[must_use]
    pub fn congestion(&self) -> NativeQuicCongestion {
        self.inner.congestion
    }

    #[must_use]
    pub fn obfs(&self) -> &Hysteria2Obfs {
        &self.inner.obfs
    }

    #[must_use]
    pub fn udp_relay(&self) -> bool {
        self.inner.udp_relay
    }

    #[must_use]
    pub fn udp_idle_timeout_secs(&self) -> u64 {
        self.inner.udp_idle_timeout_secs
    }

    #[must_use]
    pub fn explicit_udp_idle_timeout_secs(&self) -> Option<u64> {
        self.inner.explicit_udp_idle_timeout_secs
    }

    #[must_use]
    pub const fn udp_nat(&self) -> super::tun::NativeTunUdpNatPlan {
        self.udp_nat
    }

    #[must_use]
    pub fn masquerade(&self) -> &Hysteria2Masquerade {
        &self.inner.masquerade
    }

    #[must_use]
    pub fn quic(&self) -> Hysteria2QuicPlan {
        self.inner.quic
    }

    #[must_use]
    pub fn tls(&self) -> &RawTlsServerPlan {
        &self.inner.tls
    }

    #[must_use]
    pub fn handshake_timeout_secs(&self) -> Option<u64> {
        self.inner.handshake_timeout_secs
    }

    #[must_use]
    pub fn realm(&self) -> Option<&NativeHysteria2RealmPlan> {
        self.inner.realm.as_ref()
    }

    pub(crate) fn realm_mut(&mut self) -> Option<&mut NativeHysteria2RealmPlan> {
        self.inner.realm.as_mut()
    }
}

/// Server endpoint of a native `hysteria2` outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hysteria2ServerEndpoint {
    pub address: AddressPlan,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Hysteria2OutboundFlags(u8);

impl Hysteria2OutboundFlags {
    const TCP_RELAY: u8 = 1 << 0;
    const UDP_RELAY: u8 = 1 << 1;
    const DISABLE_LOSS_COMPENSATION: u8 = 1 << 2;
    const FAST_OPEN: u8 = 1 << 3;
    const SESSION_TICKETS: u8 = 1 << 4;
    const DISABLE_SNI: u8 = 1 << 5;

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

#[derive(Clone, Eq, PartialEq)]
struct NativeHysteria2OutboundInner {
    endpoint: Option<Hysteria2ServerEndpoint>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    password: Zeroizing<Box<str>>,
    flags: Hysteria2OutboundFlags,
    up_mbps: u64,
    down_mbps: u64,
    congestion: NativeQuicCongestion,
    obfs: Hysteria2Obfs,
    hopping: Option<NativeQuicHoppingPlan>,
    quic: Hysteria2QuicPlan,
    max_udp_payload_bytes: Option<u16>,
    tls: NativeRemoteTlsPlan,
    handshake_timeout_secs: Option<u64>,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
    realm: Option<NativeHysteria2RealmPlan>,
}

/// Validated `protocol: "hysteria2"` outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeHysteria2OutboundPlan {
    udp_association_mode: super::tun::UdpAssociationMode,
    inner: Box<NativeHysteria2OutboundInner>,
}

impl fmt::Debug for NativeHysteria2OutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeHysteria2OutboundPlan")
            .field("endpoint", &self.inner.endpoint)
            .field("password", &"[REDACTED]")
            .field("tcp_relay", &self.tcp_relay())
            .field("udp_relay", &self.udp_relay())
            .field("up_mbps", &self.inner.up_mbps)
            .field("down_mbps", &self.inner.down_mbps)
            .field("disable_loss_compensation", &self.disable_loss_compensation())
            .field("congestion", &self.inner.congestion)
            .field("obfs", &self.inner.obfs)
            .field("hopping", &self.inner.hopping)
            .field("quic", &self.inner.quic)
            .field("fast_open", &self.fast_open())
            .field("max_udp_payload_bytes", &self.inner.max_udp_payload_bytes)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("tls", &self.inner.tls)
            .field("session_tickets", &self.session_tickets())
            .field("disable_sni", &self.disable_sni())
            .field("handshake_timeout_secs", &self.inner.handshake_timeout_secs)
            .field("domain_resolver", &self.inner.domain_resolver)
            .field("dial_sources", &self.inner.dial_sources)
            .field("realm", &self.inner.realm)
            .finish_non_exhaustive()
    }
}

impl NativeHysteria2OutboundPlan {
    #[must_use]
    pub fn endpoint(&self) -> Option<&Hysteria2ServerEndpoint> {
        self.inner.endpoint.as_ref()
    }

    #[must_use]
    pub fn direct_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        if self.inner.realm.is_some() {
            return None;
        }
        match (&self.inner.endpoint, &self.inner.hopping) {
            (_, Some(h)) if !h.ips.is_empty() || !h.ports.is_empty() => None,
            (Some(ep), _) => Some((&ep.address, ep.port)),
            (None, _) => None,
        }
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.inner.password
    }

    #[must_use]
    pub fn tcp_relay(&self) -> bool {
        self.inner.flags.has(Hysteria2OutboundFlags::TCP_RELAY)
    }

    #[must_use]
    pub fn udp_relay(&self) -> bool {
        self.inner.flags.has(Hysteria2OutboundFlags::UDP_RELAY)
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub fn up_mbps(&self) -> u64 {
        self.inner.up_mbps
    }

    #[must_use]
    pub fn down_mbps(&self) -> u64 {
        self.inner.down_mbps
    }

    #[must_use]
    pub fn disable_loss_compensation(&self) -> bool {
        self.inner
            .flags
            .has(Hysteria2OutboundFlags::DISABLE_LOSS_COMPENSATION)
    }

    #[must_use]
    pub fn congestion(&self) -> NativeQuicCongestion {
        self.inner.congestion
    }

    #[must_use]
    pub fn obfs(&self) -> &Hysteria2Obfs {
        &self.inner.obfs
    }

    #[must_use]
    pub fn hopping(&self) -> Option<&NativeQuicHoppingPlan> {
        self.inner.hopping.as_ref()
    }

    #[must_use]
    pub fn quic(&self) -> Hysteria2QuicPlan {
        self.inner.quic
    }

    #[must_use]
    pub fn fast_open(&self) -> bool {
        self.inner.flags.has(Hysteria2OutboundFlags::FAST_OPEN)
    }

    #[must_use]
    pub fn max_udp_payload_bytes(&self) -> Option<u16> {
        self.inner.max_udp_payload_bytes
    }

    #[must_use]
    pub fn tls(&self) -> &NativeRemoteTlsPlan {
        &self.inner.tls
    }

    #[must_use]
    pub fn session_tickets(&self) -> bool {
        self.inner.flags.has(Hysteria2OutboundFlags::SESSION_TICKETS)
    }

    #[must_use]
    pub fn disable_sni(&self) -> bool {
        self.inner.flags.has(Hysteria2OutboundFlags::DISABLE_SNI)
    }

    #[must_use]
    pub fn handshake_timeout_secs(&self) -> Option<u64> {
        self.inner.handshake_timeout_secs
    }

    #[must_use]
    pub fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.inner.domain_resolver
    }

    #[must_use]
    pub fn dial_sources(&self) -> DirectDialSources {
        self.inner.dial_sources
    }

    #[must_use]
    pub fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.inner.discovery.as_ref()
    }

    #[must_use]
    pub fn realm(&self) -> Option<&NativeHysteria2RealmPlan> {
        self.inner.realm.as_ref()
    }

    pub(crate) fn realm_mut(&mut self) -> Option<&mut NativeHysteria2RealmPlan> {
        self.inner.realm.as_mut()
    }
}

fn reject_forbidden_tunnel_fields(object: &mut JsonObject, role: &str) -> Result<(), ConfigError> {
    for field in ["transport", "multiplex"] {
        if object.get_exact(field).is_some() {
            return Err(invalid(
                object.field_path(field),
                if role == "inbound" {
                    "hysteria2 inbound does not accept transport or multiplex"
                } else {
                    "hysteria2 outbound does not accept transport or multiplex"
                },
            ));
        }
    }
    Ok(())
}

fn parse_inbound_users(
    settings: &mut JsonObject,
    fallback_warn_path: &str,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Box<[NativeHysteria2InboundUser]>, ConfigError> {
    let explicit_users = settings.get_exact("users").is_some();
    let users_path = settings.field_path("users");
    let raw_users = take_array(settings, "users")?;
    if raw_users.is_empty() {
        warnings.push(ConfigWarning {
            path: if explicit_users {
                users_path
            } else {
                fallback_warn_path.to_owned()
            },
            message: "hysteria2 inbound has no configured users; all connections will fall back to masquerade until users are added via API".into(),
        });
        return Ok(Box::new([]));
    }
    let mut users = Vec::with_capacity(raw_users.len());
    let mut seen_names = HashSet::with_capacity(raw_users.len());
    let mut seen_passwords = HashSet::with_capacity(raw_users.len());
    for (idx, item) in raw_users.into_iter().enumerate() {
        let mut obj = JsonObject::from_value(item, format!("{users_path}[{idx}]"))?;
        let name_path = obj.field_path("name");
        let name = required_string(&mut obj, "name")?;
        if name.contains('\0') {
            return Err(invalid(&name_path, "hysteria2 user name cannot contain NUL bytes"));
        }
        if !seen_names.insert(name.clone()) {
            return Err(invalid(&name_path, "duplicate hysteria2 user name"));
        }

        let pw_path = obj.field_path("password");
        let raw_pw = required_string(&mut obj, "password")?;
        validate_visible_header_secret(&raw_pw, &pw_path, "password")?;
        if !seen_passwords.insert(raw_pw.as_bytes().to_vec()) {
            return Err(invalid(&pw_path, "duplicate hysteria2 user password"));
        }
        let account_id = hysteria2_account_id(&raw_pw);
        let control = parse_account_control(&mut obj, policy_refs, startup_now_ms, warnings)?;
        obj.finish()?;

        users.push(NativeHysteria2InboundUser {
            name: name.into_boxed_str(),
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            account_id,
            control,
        });
    }
    Ok(users.into_boxed_slice())
}

fn parse_gecko_packet_size(val: Value, path: &str) -> Result<(u16, u16), ConfigError> {
    match val {
        Value::Number(_) => {
            let n = u16::try_from(integer(path, &val)?)
                .ok()
                .filter(|&v| v > 0 && v <= GECKO_MAX_PACKET_SIZE)
                .ok_or_else(|| {
                    invalid(path, "gecko packetSizeBytes must be in 1..=2048")
                })?;
            Ok((n, n))
        }
        Value::Object(_) => {
            let mut range = JsonObject::from_value(val, path.to_owned())?;
            let min_path = range.field_path("min");
            let min_val = required(&mut range, "min")?;
            let min_v = u16::try_from(integer(&min_path, &min_val)?)
                .ok()
                .filter(|&v| v > 0 && v <= GECKO_MAX_PACKET_SIZE)
                .ok_or_else(|| invalid(&min_path, "gecko packetSizeBytes.min must be in 1..=2048"))?;
            let max_path = range.field_path("max");
            let max_val = required(&mut range, "max")?;
            let max_v = u16::try_from(integer(&max_path, &max_val)?)
                .ok()
                .filter(|&v| v > 0 && v <= GECKO_MAX_PACKET_SIZE)
                .ok_or_else(|| invalid(&max_path, "gecko packetSizeBytes.max must be in 1..=2048"))?;
            range.finish()?;
            if min_v > max_v {
                return Err(invalid(
                    &min_path,
                    "gecko packetSizeBytes requires 0 < min <= max <= 2048",
                ));
            }
            Ok((min_v, max_v))
        }
        _ => Err(wrong_type(path, "positive integer or {\"min\", \"max\"} object")),
    }
}

fn parse_obfs_clean(mut obj: JsonObject) -> Result<Hysteria2Obfs, ConfigError> {
    let type_path = obj.field_path("type");
    let kind = optional_string(&mut obj, "type")?.unwrap_or_else(|| "none".to_owned());
    match kind.as_str() {
        "none" => {
            obj.finish()?;
            Ok(Hysteria2Obfs::None)
        }
        "salamander" => {
            let pw_path = obj.field_path("password");
            let pw = required_string(&mut obj, "password")?;
            if pw.len() < MIN_OBFS_PASSWORD_BYTES {
                return Err(invalid(
                    &pw_path,
                    "salamander obfs password must be at least 4 UTF-8 bytes",
                ));
            }
            obj.finish()?;
            Ok(Hysteria2Obfs::Salamander {
                password: Zeroizing::new(pw.into_boxed_str()),
            })
        }
        "gecko" => {
            let pw_path = obj.field_path("password");
            let pw = required_string(&mut obj, "password")?;
            if pw.len() < MIN_OBFS_PASSWORD_BYTES {
                return Err(invalid(
                    &pw_path,
                    "gecko obfs password must be at least 4 UTF-8 bytes",
                ));
            }
            let size_path = obj.field_path("packetSizeBytes");
            let (min_packet_size, max_packet_size) = match obj.take_exact("packetSizeBytes") {
                None => (GECKO_DEFAULT_MIN_PACKET, GECKO_DEFAULT_MAX_PACKET),
                Some(val) => parse_gecko_packet_size(val, &size_path)?,
            };
            obj.finish()?;
            Ok(Hysteria2Obfs::Gecko {
                password: Zeroizing::new(pw.into_boxed_str()),
                min_packet_size,
                max_packet_size,
            })
        }
        _ => Err(invalid(
            type_path,
            "supported hysteria2 obfs types are none, salamander, and gecko",
        )),
    }
}

fn parse_masquerade_headers(settings: &mut JsonObject) -> Result<BTreeMap<String, Box<[String]>>, ConfigError> {
    let Some(val) = settings.take_exact("headers") else {
        return Ok(BTreeMap::new());
    };
    let path = settings.field_path("headers");
    let Value::Object(headers) = val else {
        return Err(wrong_type(path, "object of HTTP response headers"));
    };
    let mut seen_lower = HashSet::new();
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    for (name, configured) in headers {
        let h_path = field_path(&path, &name);
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(is_token)
            || is_protected_header(&name)
            || lower == "host"
            || !seen_lower.insert(lower.clone())
        {
            return Err(invalid(&h_path, "invalid, reserved, or duplicate HTTP response header"));
        }
        let values = match configured {
            Value::String(s) => vec![Value::String(s)],
            Value::Array(arr) if !arr.is_empty() => arr,
            _ => return Err(wrong_type(&h_path, "string or non-empty string array")),
        };
        let mut parsed = Vec::with_capacity(values.len());
        for (idx, item) in values.into_iter().enumerate() {
            let v_path = format!("{h_path}[{idx}]");
            let Value::String(text) = item else {
                return Err(wrong_type(&v_path, "string HTTP header value"));
            };
            if text.starts_with([' ', '\t'])
                || text.ends_with([' ', '\t'])
                || text
                    .bytes()
                    .any(|b| b == 0 || b == b'\r' || b == b'\n' || (b.is_ascii_control() && b != b'\t'))
            {
                return Err(invalid(&v_path, "invalid HTTP response header value"));
            }
            total_bytes = total_bytes.saturating_add(name.len() + text.len() + 32);
            if total_bytes > MAX_MASQ_HEADER_BYTES {
                return Err(invalid(&path, "masquerade response headers exceed 16 KiB"));
            }
            parsed.push(text);
        }
        out.insert(lower, parsed.into_boxed_slice());
    }
    Ok(out)
}

#[allow(
    clippy::too_many_lines,
    reason = "Hysteria 2 masquerade parser validates 404, file, string, and HTTP/Unix reverse-proxy modes in one pass"
)]
fn parse_masquerade(
    mut obj: JsonObject,
    certificates: &mut Certificates<'_>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Hysteria2Masquerade, ConfigError> {
    let type_path = obj.field_path("type");
    let kind = optional_string(&mut obj, "type")?.unwrap_or_else(|| "404".to_owned());
    match kind.as_str() {
        "404" => {
            if obj.get_exact("settings").is_some() {
                return Err(invalid(
                    obj.field_path("settings"),
                    "masquerade type \"404\" forbids settings",
                ));
            }
            obj.finish()?;
            Ok(Hysteria2Masquerade::NotFound)
        }
        "file" => {
            let mut settings = take_object(&mut obj, "settings")?
                .ok_or_else(|| missing(&obj, "settings"))?;
            obj.finish()?;
            let dir_path = settings.field_path("directory");
            let raw_dir = required_string(&mut settings, "directory")?;
            settings.finish()?;
            if raw_dir.contains('\0') {
                return Err(invalid(&dir_path, "masquerade file directory cannot contain NUL"));
            }
            let resolved = match certificates.directory() {
                Some(base) if Path::new(&raw_dir).is_relative() => base.join(&raw_dir),
                _ => PathBuf::from(&raw_dir),
            };
            let meta = std::fs::metadata(&resolved)
                .map_err(|_| invalid(&dir_path, "masquerade file directory is not readable"))?;
            if !meta.is_dir() {
                return Err(invalid(&dir_path, "masquerade file directory is not a directory"));
            }
            if std::fs::read_dir(&resolved).is_err() {
                return Err(invalid(&dir_path, "masquerade file directory cannot be read"));
            }
            Ok(Hysteria2Masquerade::File {
                directory: resolved,
            })
        }
        "string" => {
            let mut settings = take_object(&mut obj, "settings")?
                .ok_or_else(|| missing(&obj, "settings"))?;
            obj.finish()?;
            let content = required_string(&mut settings, "content")?;
            let status_path = settings.field_path("statusCode");
            let status_code = match settings.take_exact("statusCode") {
                None => 200_u16,
                Some(val) => {
                    let code = u16::try_from(integer(&status_path, &val)?).ok();
                    match code {
                        Some(233) => {
                            return Err(invalid(
                                &status_path,
                                "masquerade string statusCode cannot be 233 (reserved for Hysteria 2 auth)",
                            ));
                        }
                        Some(c) if (200..=599).contains(&c) => c,
                        _ => {
                            return Err(invalid(
                                &status_path,
                                "masquerade string statusCode must be in 200..=599 (excluding 233)",
                            ));
                        }
                    }
                }
            };
            let headers = parse_masquerade_headers(&mut settings)?;
            settings.finish()?;
            Ok(Hysteria2Masquerade::String {
                status_code,
                headers,
                content: content.into_boxed_str(),
            })
        }
        "proxy" => {
            let mut settings = take_object(&mut obj, "settings")?
                .ok_or_else(|| missing(&obj, "settings"))?;
            obj.finish()?;
            let settings_path = settings.path().to_owned();
            let url_path = settings.field_path("url");
            let url_raw = optional_string(&mut settings, "url")?;
            let unix_path_field = settings.field_path("unixPath");
            let unix_raw = optional_string(&mut settings, "unixPath")?;
            let rewrite_host = optional_bool(&mut settings, "rewriteHost")?.unwrap_or(false);
            let x_forwarded = optional_bool(&mut settings, "xForwarded")?.unwrap_or(false);
            let tls_path = settings.field_path("tls");
            let tls_obj = take_object(&mut settings, "tls")?;
            settings.finish()?;

            let (target, is_https, default_host) = match (url_raw, unix_raw) {
                (Some(_), Some(_)) => {
                    return Err(invalid(
                        &unix_path_field,
                        "masquerade proxy url and unixPath are mutually exclusive",
                    ));
                }
                (None, None) => {
                    return Err(invalid(
                        &settings_path,
                        "masquerade proxy requires either url or unixPath",
                    ));
                }
                (Some(url_str), None) => {
                    let parsed = parse_http_url_basic(&url_str, &url_path)?;
                    let host = parsed.origin.host.to_string();
                    let is_https = parsed.origin.https;
                    (
                        Hysteria2MasqueradeProxyTarget::Url {
                            canonical_url: parsed.canonical.into_boxed_str(),
                            origin: parsed.origin,
                        },
                        is_https,
                        Some(host),
                    )
                }
                (None, Some(unix_str)) => {
                    let _ = super::api::validate_unix_socket_path(
                        &unix_str,
                        &unix_path_field,
                        None,
                        None,
                        tun_platform,
                        "unixPath masquerade proxy is only supported on Unix platforms",
                    )?;
                    (
                        Hysteria2MasqueradeProxyTarget::Unix {
                            path: unix_str.into_boxed_str(),
                        },
                        false,
                        None,
                    )
                }
            };

            if !is_https && tls_obj.is_some() {
                return Err(invalid(
                    tls_path,
                    "masquerade proxy tls is only allowed for https:// URLs",
                ));
            }
            let cert_dir = certificates.directory().map(Path::to_path_buf);
            let tls = tls_obj
                .map(|obj| {
                    let parsed = parse_client_tls_with_options(
                        obj,
                        certificates,
                        cert_dir.as_deref(),
                        None,
                        ClientTlsParseOptions {
                            default_alpn: Some(&["http/1.1"]),
                            default_server_name: default_host.as_deref(),
                            flags: ClientTlsPolicyFlags::default()
                                .with(ClientTlsPolicyFlags::ALLOW_ECH, false),
                            ..ClientTlsParseOptions::default()
                        },
                        warnings,
                    )?;
                    if let Some(alpn) = parsed.tls.alpn.as_deref()
                        && !alpn.is_empty()
                        && !alpn.iter().any(|token| token.as_ref() == "http/1.1")
                    {
                        return Err(invalid(
                            format!("{tls_path}.alpn"),
                            "Hysteria 2 masquerade proxy TLS ALPN must include \"http/1.1\" or be []",
                        ));
                    }
                    if parsed.tls.insecure {
                        warnings.push(ConfigWarning {
                            path: format!("{tls_path}.insecure"),
                            message: "high severity: masquerade proxy disables TLS certificate verification".into(),
                        });
                    }
                    Ok::<_, ConfigError>(parsed.tls)
                })
                .transpose()?;
            Ok(Hysteria2Masquerade::Proxy(Box::new(
                Hysteria2MasqueradeProxyPlan {
                    target,
                    rewrite_host,
                    x_forwarded,
                    tls,
                },
            )))
        }
        _ => Err(invalid(
            type_path,
            "supported hysteria2 masquerade types are 404, file, proxy, and string",
        )),
    }
}

fn parse_node_quic(
    mut quic: JsonObject,
    inbound: bool,
    limits: GeneralLimits,
    general_quic: NativeQuicGeneralPlan,
) -> Result<Hysteria2QuicPlan, ConfigError> {
    let spec = QuicNodeSpec::hysteria2();
    let max_idle_timeout_secs = take_idle_timeout(&mut quic, spec)?;
    let max_incoming_streams = if inbound {
        let path = quic.field_path("maxIncomingStreams");
        match quic.take_exact("maxIncomingStreams") {
            None => DEFAULT_MAX_INCOMING_STREAMS,
            Some(val) => {
                let raw = integer(&path, &val)?;
                u32::try_from(raw)
                    .ok()
                    .filter(|&v| v >= MIN_MAX_INCOMING_STREAMS)
                    .ok_or_else(|| {
                        invalid(path, "maxIncomingStreams must be at least 8")
                    })?
            }
        }
    } else {
        DEFAULT_MAX_INCOMING_STREAMS
    };
    let configured_keep_alive_secs = if inbound {
        Some(0)
    } else {
        let path = quic.field_path("keepAliveSecs");
        quic.take_exact("keepAliveSecs").map(|value| {
            let raw = integer(&path, &value)?;
            u32::try_from(raw).map_err(|_| invalid(path, "keepAliveSecs exceeds supported u32 range"))
        }).transpose()?
    };
    let windows = parse_windows(&mut quic, limits.quic)?;
    let initial_packet_size_bytes = parse_initial_packet_size(&mut quic)?;
    let disable_path_mtu_discovery =
        optional_bool(&mut quic, "disablePathMtuDiscovery")?.unwrap_or(false);
    let disable_stateless_reset =
        inbound && optional_bool(&mut quic, "disableStatelessReset")?.unwrap_or(false);
    let gso = parse_node_gso(&mut quic, general_quic)?;
    quic.finish()?;
    Ok(Hysteria2QuicPlan {
        max_idle_timeout_secs,
        configured_keep_alive_secs,
        max_incoming_streams,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        disable_stateless_reset,
        gso,
    })
}

fn parse_inbound_tls(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(RawTlsServerPlan, Option<u64>), ConfigError> {
    let mut security = take_object(object, "security")?.ok_or_else(|| missing(object, "security"))?;
    let handshake_timeout_secs = take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let sec_type_path = security.field_path("type");
    let sec_type = required_string(&mut security, "type")?;
    let mut settings = take_object(&mut security, "settings")?
        .unwrap_or_else(|| empty_object(security.field_path("settings")));
    security.finish()?;
    if sec_type != "tls" {
        return Err(invalid(
            sec_type_path,
            "hysteria2 requires security.type \"tls\"",
        ));
    }

    let alpn_path = settings.field_path("alpn");
    let alpn_value = match settings.take_exact("alpn") {
        None => Value::Array(vec![Value::from("h3")]),
        Some(Value::Array(tokens))
            if matches!(tokens.as_slice(), [single] if single.as_str() == Some("h3")) =>
        {
            Value::Array(tokens)
        }
        Some(Value::Array(_)) => {
            return Err(invalid(alpn_path, "hysteria2 TLS ALPN must be [\"h3\"]"));
        }
        Some(_) => return Err(wrong_type(alpn_path, "array")),
    };

    let min_ver = optional_string(&mut settings, "minVersion")?;
    let min_ver_explicit = min_ver.is_some();
    let max_ver_path = settings.field_path("maxVersion");
    let max_ver = optional_string(&mut settings, "maxVersion")?;
    if min_ver.as_deref().is_some_and(|v| !matches!(v, "1.2" | "1.3")) {
        return Err(invalid(
            settings.field_path("minVersion"),
            "supported TLS versions are 1.2 and 1.3",
        ));
    }
    match max_ver.as_deref() {
        None | Some("1.3") => {}
        Some("1.2") => {
            return Err(invalid(max_ver_path, "hysteria2 requires TLS maxVersion >= \"1.3\""));
        }
        Some(_) => return Err(invalid(max_ver_path, "invalid TLS maximum version")),
    }
    let session_tickets = optional_bool(&mut settings, "sessionTickets")?.unwrap_or(true);
    let mut versions = match min_ver.as_deref() {
        Some("1.3") => TlsVersions::Tls13,
        _ => TlsVersions::Tls12And13,
    };

    let server_extras = parse_server_tls_common_extras(
        &mut settings,
        &mut versions,
        min_ver_explicit,
        true,
        certificates.directory(),
        warnings,
    )?;
    if server_extras.tls12_cipher_suites.is_some() && versions != TlsVersions::Tls13 {
        warnings.push(ConfigWarning {
            path: settings.field_path("cipherSuites"),
            message: "cipherSuites only applies to TLS 1.2 and has no effect when effective minVersion is 1.3".into(),
        });
    }
    let options = RawTlsOptions {
        versions: TlsVersions::Tls13,
        session_tickets,
    };
    let client_auth =
        super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
    let (entries, _) = server_entries(&mut settings, certificates)?;
    let path = settings.path().to_owned();
    settings.finish()?;

    let err_path = path.clone();
    let plan = crate::TlsPlan::native_server_entries(
        crate::tls::parse_raw_alpn_value(Some(alpn_value), &alpn_path)?,
        entries,
        Box::new([]),
    )
    .with_raw_options(options)
    .with_client_auth(client_auth);
    let plan = server_extras.apply_to(plan);
    let raw_server = plan
        .raw_server()
        .cloned()
        .ok_or_else(|| invalid(err_path, "compiled Hysteria 2 server TLS plan missing"))?;
    Ok((raw_server, handshake_timeout_secs))
}

/// Parses one native JSON `protocol: "hysteria2"` inbound.
#[allow(
    clippy::too_many_lines,
    reason = "native Hysteria 2 inbound parser validates TLS, users, congestion, obfs, masquerade, realm, and QUIC tuning in one pass"
)]
pub(super) fn parse_inbound(
    inbound: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<NativeHysteria2InboundPlan, ConfigError> {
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
    reject_forbidden_tunnel_fields(inbound, "inbound")?;
    let (tls, handshake_timeout_secs) = parse_inbound_tls(inbound, certificates, warnings)?;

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

    let up_path = settings.field_path("upMbps");
    let up_mbps = match settings.take_exact("upMbps") {
        None => 0_u64,
        Some(v) => integer(&up_path, &v)?,
    };
    let down_path = settings.field_path("downMbps");
    let down_mbps = match settings.take_exact("downMbps") {
        None => 0_u64,
        Some(v) => integer(&down_path, &v)?,
    };
    let disable_loss_comp_path = settings.field_path("disableLossCompensation");
    let disable_loss_compensation =
        optional_bool(&mut settings, "disableLossCompensation")?.unwrap_or(false);
    let ignore_bw_path = settings.field_path("ignoreClientBandwidth");
    let ignore_client_bandwidth =
        optional_bool(&mut settings, "ignoreClientBandwidth")?.unwrap_or(false);
    if ignore_client_bandwidth {
        if up_mbps > 0 {
            return Err(invalid(
                &up_path,
                "upMbps cannot be positive when ignoreClientBandwidth is true",
            ));
        }
        if down_mbps > 0 {
            return Err(invalid(
                &down_path,
                "downMbps cannot be positive when ignoreClientBandwidth is true",
            ));
        }
        if disable_loss_compensation {
            return Err(invalid(
                &disable_loss_comp_path,
                "disableLossCompensation cannot be true when ignoreClientBandwidth is true",
            ));
        }
        let _ = ignore_bw_path;
    }

    let congestion = take_object(&mut settings, "congestion")?
        .map(|obj| parse_congestion(obj, false))
        .transpose()?
        .unwrap_or_default();
    let obfs = take_object(&mut settings, "obfs")?
        .map(parse_obfs_clean)
        .transpose()?
        .unwrap_or_default();

    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let idle_path = settings.field_path("udpIdleTimeoutSecs");
    let explicit_idle = settings.get_exact("udpIdleTimeoutSecs").is_some();
    let explicit_udp_idle_timeout_secs = match settings.take_exact("udpIdleTimeoutSecs") {
        None => None,
        Some(val) => {
            let secs = integer(&idle_path, &val)?;
            if !(MIN_UDP_IDLE_TIMEOUT_SECS..=MAX_UDP_IDLE_TIMEOUT_SECS).contains(&secs) {
                return Err(invalid(
                    &idle_path,
                    "udpIdleTimeoutSecs must be in 2..=600",
                ));
            }
            Some(secs)
        }
    };
    let udp_idle_timeout_secs = explicit_udp_idle_timeout_secs.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT_SECS);
    if !udp_relay && explicit_idle {
        warnings.push(ConfigWarning {
            path: idle_path,
            message: "udpIdleTimeoutSecs is ignored when udpRelay is false".into(),
        });
    }
    let udp_nat = super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "hysteria2 settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;

    let masquerade = take_object(&mut settings, "masquerade")?
        .map(|obj| parse_masquerade(obj, certificates, tun_platform, warnings))
        .transpose()?
        .unwrap_or_default();
    let quic = take_object(&mut settings, "quic")?
        .map(|obj| parse_node_quic(obj, true, limits, general_quic))
        .transpose()?
        .unwrap_or(Hysteria2QuicPlan {
            configured_keep_alive_secs: Some(0),
            gso: general_quic.gso,
            ..Hysteria2QuicPlan::default()
        });
    let realm = take_object(&mut settings, "realm")?
        .map(|obj| {
            parse_hysteria2_realm(
                obj,
                certificates,
                None,
                DirectDialSources::default(),
                true,
                warnings,
            )
        })
        .transpose()?;
    settings.finish()?;

    Ok(NativeHysteria2InboundPlan {
        udp_nat,
        inner: Box::new(NativeHysteria2InboundInner {
            users,
            up_mbps,
            down_mbps,
            disable_loss_compensation,
            ignore_client_bandwidth,
            congestion,
            obfs,
            udp_relay,
            udp_idle_timeout_secs,
            explicit_udp_idle_timeout_secs,
            masquerade,
            quic,
            tls,
            handshake_timeout_secs,
            realm,
        }),
    })
}

fn parse_outbound_endpoint_and_hopping(
    object: &mut JsonObject,
    hopping_val: Option<&Value>,
    hopping_path: &str,
) -> Result<(Hysteria2ServerEndpoint, Option<crate::ServerDiscoveryPlan>), ConfigError> {
    let peek = hopping_val
        .map(|val| peek_hopping_value(val, hopping_path.to_owned()))
        .transpose()?;
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        false,
        "hysteria2 outbound does not support server.unixPath",
        peek.as_ref(),
        crate::TunHostPlatform::Linux,
    )?;
    match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => Ok((Hysteria2ServerEndpoint { address, port }, discovery)),
        crate::OutboundServerEndpointPlan::Unix { .. } => {
            unreachable!("unixPath rejected when allow_unix is false")
        }
    }
}

/// Parses one native JSON `protocol: "hysteria2"` outbound.
#[allow(
    clippy::too_many_lines,
    reason = "native Hysteria 2 outbound parser validates endpoint, realm, hopping, TLS, congestion, obfs, and QUIC tuning in one pass"
)]
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    ctx: &mut super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<NativeHysteria2OutboundPlan, ConfigError> {
    let super::outbounds::OutboundSecurityCtx {
        certificates,
        dns,
        limits,
        general_quic,
        domain_resolver,
        dial_sources,
        default_fingerprint,
        has_detour,
        warnings,
        ..
    } = ctx;
    let limits = *limits;
    let general_quic = *general_quic;
    let domain_resolver = *domain_resolver;
    let dial_sources = *dial_sources;
    let default_fingerprint = *default_fingerprint;
    let has_detour = *has_detour;
    reject_forbidden_tunnel_fields(object, "outbound")?;
    let mut settings = take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let realm = take_object(&mut settings, "realm")?
        .map(|obj| parse_hysteria2_realm(obj, certificates, Some(dns), dial_sources, false, warnings))
        .transpose()?;
    let hopping_path = settings.field_path("hopping");
    let hopping_preview = settings.get_exact("hopping").cloned();
    let (endpoint, discovery, has_hopping_ips) = if realm.is_some() {
        if object.get_exact("server").is_some() {
            return Err(invalid(
                object.field_path("server"),
                "hysteria2 outbound cannot combine settings.realm with server",
            ));
        }
        if hopping_preview.is_some() {
            return Err(invalid(
                &hopping_path,
                "hysteria2 outbound cannot combine settings.realm with hopping",
            ));
        }
        (None, None, false)
    } else {
        let (ep, disc) = parse_outbound_endpoint_and_hopping(
            object,
            hopping_preview.as_ref(),
            &hopping_path,
        )?;
        let hop_ips = hopping_preview
            .as_ref()
            .and_then(|v| v.get("ips"))
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        (Some(ep), disc, hop_ips)
    };

    let mut security = take_object(object, "security")?.ok_or_else(|| missing(object, "security"))?;
    let handshake_timeout_secs = take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let sec_type_path = security.field_path("type");
    let sec_type = required_string(&mut security, "type")?;
    let mut tls_settings = take_object(&mut security, "settings")?
        .unwrap_or_else(|| empty_object(security.field_path("settings")));
    let tls_settings_path = tls_settings.path().to_owned();
    security.finish()?;
    if sec_type != "tls" {
        return Err(invalid(
            sec_type_path,
            "hysteria2 outbound requires security.type \"tls\"",
        ));
    }
    let session_tickets = optional_bool(&mut tls_settings, "sessionTickets")?.unwrap_or(true);

    let default_sni = if has_hopping_ips {
        None
    } else if let Some(ref realm_plan) = realm {
        Some(realm_plan.server_origin().host.as_ref())
    } else {
        match endpoint.as_ref().map(|e| &e.address) {
            Some(AddressPlan::Domain(domain)) => Some(domain.as_str()),
            _ => None,
        }
    };
    let cert_dir = certificates.directory().map(Path::to_path_buf);
    let parsed_tls = parse_client_tls_with_options(
        tls_settings,
        certificates,
        cert_dir.as_deref(),
        Some(dns),
        ClientTlsParseOptions {
            locked_alpn: Some(&["h3"]),
            default_alpn: Some(&["h3"]),
            default_server_name: default_sni,
            default_fingerprint,
            flags: ClientTlsPolicyFlags::empty()
                .with(ClientTlsPolicyFlags::QUIC_CARRIER, true)
                .with(ClientTlsPolicyFlags::ALLOW_DISABLE_SNI, true)
                .with(ClientTlsPolicyFlags::FAIL_CLOSED_NON_RUSTLS, true)
                .with(ClientTlsPolicyFlags::ALLOW_ECH, true)
                .with(ClientTlsPolicyFlags::HAS_DETOUR, has_detour),
        },
        warnings,
    )?;
    if parsed_tls.tls.insecure {
        warnings.push(ConfigWarning {
            path: format!("{tls_settings_path}.insecure"),
            message: "high severity: hysteria2 outbound disables TLS certificate verification".into(),
        });
    } else if has_hopping_ips
        && parsed_tls.tls.server_name.is_none()
        && parsed_tls.tls.verify_server_names.is_none()
        && !parsed_tls
            .tls
            .trust
            .as_ref()
            .is_some_and(crate::RemoteTlsTrustExpr::has_nameless_anchor)
    {
        return Err(invalid(
            tls_settings_path,
            "hopping.ips with insecure: false requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
        ));
    }

    let pw_path = settings.field_path("password");
    let raw_pw = required_string(&mut settings, "password")?;
    validate_visible_header_secret(&raw_pw, &pw_path, "password")?;

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay_path = settings.field_path("udpRelay");
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &udp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let up_path = settings.field_path("upMbps");
    let up_mbps = match settings.take_exact("upMbps") {
        None => 0_u64,
        Some(v) => integer(&up_path, &v)?,
    };
    let down_path = settings.field_path("downMbps");
    let down_mbps = match settings.take_exact("downMbps") {
        None => 0_u64,
        Some(v) => integer(&down_path, &v)?,
    };
    let loss_path = settings.field_path("disableLossCompensation");
    let explicit_loss = settings.get_exact("disableLossCompensation").is_some();
    let disable_loss_compensation =
        optional_bool(&mut settings, "disableLossCompensation")?.unwrap_or(false);
    if up_mbps == 0 && explicit_loss && disable_loss_compensation {
        warnings.push(ConfigWarning {
            path: loss_path,
            message: "disableLossCompensation is ignored while upMbps is 0 (non-Brutal adaptive congestion)".into(),
        });
    }

    let congestion = take_object(&mut settings, "congestion")?
        .map(|obj| parse_congestion(obj, false))
        .transpose()?
        .unwrap_or_default();
    let obfs = take_object(&mut settings, "obfs")?
        .map(parse_obfs_clean)
        .transpose()?
        .unwrap_or_default();
    let hopping = take_object(&mut settings, "hopping")?
        .map(|obj| parse_hopping(obj, Some(dial_sources)))
        .transpose()?;
    let quic_path = settings.field_path("quic");
    let chrome_parrot_active = parsed_tls.tls.fingerprint == Some(BrowserFingerprint::Chrome133);
    let quic = take_object(&mut settings, "quic")?
        .map(|obj| {
            if chrome_parrot_active {
                let mask = detect_chrome_parrot_overridden_quic_mask(&obj, false);
                if let Some(message) = chrome_parrot_overridden_warning_message(mask) {
                    warnings.push(ConfigWarning {
                        path: quic_path.clone(),
                        message: message.into(),
                    });
                }
            }
            parse_node_quic(obj, false, limits, general_quic)
        })
        .transpose()?
        .unwrap_or(Hysteria2QuicPlan {
            gso: general_quic.gso,
            ..Hysteria2QuicPlan::default()
        });
    let fast_open = optional_bool(&mut settings, "fastOpen")?.unwrap_or(false);
    let mtu_path = settings.field_path("maxUdpPayloadBytes");
    let explicit_mtu = settings.get_exact("maxUdpPayloadBytes").is_some();
    let max_udp_payload_bytes = match settings.take_exact("maxUdpPayloadBytes") {
        None => None,
        Some(val) => {
            let n = u16::try_from(integer(&mtu_path, &val)?)
                .ok()
                .filter(|&v| v >= MIN_UDP_PAYLOAD_BYTES)
                .ok_or_else(|| {
                    invalid(&mtu_path, "maxUdpPayloadBytes must be in 256..=65535")
                })?;
            Some(n)
        }
    };
    let max_udp_payload_bytes = if !udp_relay && explicit_mtu {
        warnings.push(ConfigWarning {
            path: mtu_path,
            message: "maxUdpPayloadBytes is ignored when udpRelay is false".into(),
        });
        None
    } else {
        max_udp_payload_bytes
    };
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;
    settings.finish()?;

    let mut flags = 0u8;
    if tcp_relay {
        flags |= Hysteria2OutboundFlags::TCP_RELAY;
    }
    if udp_relay {
        flags |= Hysteria2OutboundFlags::UDP_RELAY;
    }
    if disable_loss_compensation {
        flags |= Hysteria2OutboundFlags::DISABLE_LOSS_COMPENSATION;
    }
    if fast_open {
        flags |= Hysteria2OutboundFlags::FAST_OPEN;
    }
    if session_tickets {
        flags |= Hysteria2OutboundFlags::SESSION_TICKETS;
    }
    if parsed_tls.disable_sni {
        flags |= Hysteria2OutboundFlags::DISABLE_SNI;
    }

    Ok(NativeHysteria2OutboundPlan {
        udp_association_mode,
        inner: Box::new(NativeHysteria2OutboundInner {
            endpoint,
            discovery,
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            flags: Hysteria2OutboundFlags(flags),
            up_mbps,
            down_mbps,
            congestion,
            obfs,
            hopping,
            quic,
            max_udp_payload_bytes,
            tls: parsed_tls.tls,
            handshake_timeout_secs,
            domain_resolver,
            dial_sources,
            realm,
        }),
    })
}

#[cfg(test)]
mod tests {
    use crate::{OutboundProtocolPlan, parse_native_config_json};

    #[test]
    fn hysteria2_outbound_parses_session_tickets_and_local_port_hopping() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [
                {
                    "tag": "hy-no-tickets",
                    "protocol": "hysteria2",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "tls",
                        "settings": {"insecure": true, "sessionTickets": false}
                    },
                    "settings": {
                        "password": "pw",
                        "hopping": {"intervalSecs": 5}
                    }
                },
                {
                    "tag": "hy-default-tickets",
                    "protocol": "hysteria2",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "tls",
                        "settings": {"insecure": true}
                    },
                    "settings": {"password": "pw"}
                }
            ],
            "route": {"final": "hy-no-tickets"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).expect("parse hysteria2");
        let OutboundProtocolPlan::Hysteria2(out0) = plan.outbounds()[0].protocol() else {
            panic!("expected hysteria2 outbound");
        };
        assert!(!out0.session_tickets());
        let hopping = out0.hopping().expect("pure local port hopping");
        assert!(hopping.ports.is_empty());
        assert!(hopping.ips.is_empty());
        assert_eq!(hopping.interval_secs, (5, 5));

        let OutboundProtocolPlan::Hysteria2(out1) = plan.outbounds()[1].protocol() else {
            panic!("expected hysteria2 outbound");
        };
        assert!(out1.session_tickets());
    }

    #[test]
    fn hysteria2_rejects_pq_only_groups_with_explicit_min_version_12() {
        let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let inbound_bad = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14441},
                "security": {
                    "type": "tls",
                    "settings": {
                        "minVersion": "1.2",
                        "keyExchangeGroups": ["X25519MLKEM768"],
                        "certificates": [{"cert": cert_pem, "key": key_pem}]
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&inbound_bad.to_string()).unwrap_err();
        assert!(err.to_string().contains("PQ-only"), "unexpected err: {err}");

        let inbound_ok = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14441},
                "security": {
                    "type": "tls",
                    "settings": {
                        "keyExchangeGroups": ["X25519MLKEM768"],
                        "certificates": [{"cert": cert_pem, "key": key_pem}]
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        parse_native_config_json(&inbound_ok.to_string()).expect("omitted minVersion with PQ-only must pass");

        let outbound_bad = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "hy-out",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "insecure": true,
                        "minVersion": "1.2",
                        "keyExchangeGroups": ["X25519MLKEM768"]
                    }
                },
                "settings": {"password": "pw"}
            }],
            "route": {"final": "hy-out"}
        });
        let err = parse_native_config_json(&outbound_bad.to_string()).unwrap_err();
        assert!(err.to_string().contains("PQ-only"), "unexpected err: {err}");
    }
}
