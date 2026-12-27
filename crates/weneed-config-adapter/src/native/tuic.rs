// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON TUIC v5 (`protocol: "tuic"`) inbound/outbound parser and live validation.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, NativeConnectionPolicyPlan, PolicyReferences, parse_account_control,
    take_positive_timeout,
};
use super::quic::{
    NativeBbrProfile, NativeQuicCongestion, NativeQuicHoppingPlan, NativeQuicWindowPlan,
    QuicNodeSpec, chrome_parrot_overridden_warning_message,
    detect_chrome_parrot_overridden_quic_mask, parse_congestion, parse_hopping,
    parse_initial_packet_size, parse_node_gso, parse_windows, peek_hopping_value,
    take_idle_timeout,
};
use super::rules::remote::{
    ClientTlsParseOptions, ClientTlsPolicyFlags, NativeRemoteTlsPlan,
    parse_client_tls_with_options,
};
use super::security::{parse_server_tls_common_extras, server_entries};
use super::vless::decode_uuid;
use super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required_string,
    sha256_bytes, take_array, take_object, wrong_type,
};
use crate::config::GeneralLimits;
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::{
    AddressPlan, BrowserFingerprint, ConfigError, ConfigWarning, NativeQuicGeneralPlan,
    RawTlsOptions, RawTlsServerPlan, TlsVersions,
};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const DEFAULT_AUTH_TIMEOUT_SECS: u64 = 3;
const MIN_AUTH_TIMEOUT_SECS: u64 = 1;
const MAX_AUTH_TIMEOUT_SECS: u64 = 60;
const DEFAULT_HEARTBEAT_SECS: u64 = 10;
const MAX_HEARTBEAT_SECS: u64 = 60;
const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 60;
const MIN_UDP_IDLE_TIMEOUT_SECS: u64 = 2;
const MAX_UDP_IDLE_TIMEOUT_SECS: u64 = 600;
const DEFAULT_MAX_INCOMING_STREAMS: u32 = 1024;
const MIN_MAX_INCOMING_STREAMS: u32 = 8;
const MIN_UDP_PAYLOAD_BYTES: u16 = 256;

const DEFAULT_TUIC_INITIAL_CWND: NonZeroU32 = NonZeroU32::MIN.saturating_add(31);
const DEFAULT_TUIC_IDLE_TIMEOUT_SECS: NonZeroU32 = NonZeroU32::MIN.saturating_add(29);

/// Formats a 16-byte binary UUID as canonical 36-character lowercase RFC 9562 text.
#[must_use]
pub fn format_canonical_tuic_uuid(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (idx, &byte) in id.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        if let (Some(&hi), Some(&lo)) = (
            HEX_LOWER.get(usize::from(byte >> 4)),
            HEX_LOWER.get(usize::from(byte & 0x0f)),
        ) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

/// Derives domain-separated non-credential TUIC `accountId`:
/// `tuic:<SHA256("weneed-account-id:tuic:" + uuid_16B)_hex_12>`.
#[must_use]
pub fn tuic_account_id(uuid: &[u8; 16]) -> Box<str> {
    let mut material = Zeroizing::new(Vec::with_capacity(23 + 16));
    material.extend_from_slice(b"weneed-account-id:tuic:");
    material.extend_from_slice(uuid);
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(5 + 12);
    out.push_str("tuic:");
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

fn default_tuic_congestion() -> NativeQuicCongestion {
    NativeQuicCongestion::Bbr {
        profile: NativeBbrProfile::Standard,
        initial_cwnd_packets: DEFAULT_TUIC_INITIAL_CWND,
    }
}

fn strict_tuic_uuid(
    text: &str,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<[u8; 16], ConfigError> {
    if text.is_empty() || text.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(invalid(
            path,
            "TUIC UUID cannot be blank or contain whitespace",
        ));
    }
    let Some(id) = decode_uuid(text) else {
        return Err(invalid(
            path,
            "invalid TUIC UUID (expected 36-character hyphenated, 32-character hex, {uuid}, or urn:uuid: format)",
        ));
    };
    if id == [0; 16] || id == [u8::MAX; 16] {
        return Err(invalid(path, "reserved TUIC UUID"));
    }
    let canonical = text.len() == 36 && !text.bytes().any(|b| b.is_ascii_uppercase());
    let v4 = id[6] >> 4 == 4 && id[8] >> 6 == 2;
    if !canonical || !v4 {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "TUIC UUID is not a canonical lowercase RFC 9562 UUIDv4".into(),
        });
    }
    Ok(id)
}

/// Outbound TUIC UDP relay encapsulation mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TuicUdpEncoding {
    /// Standard TUIC v5 QUIC Datagram (`Packet(0x02)` with fragmentation).
    #[default]
    Native,
    /// TUIC v5 per-packet QUIC `UniStream` (`Packet(0x02)` reliable stream).
    Quic,
    /// Ecosystem extension: `sing-uot` v2 (`sp.v2.udp-over-tcp.arpa`, `isConnect=1`) over `Connect(0x01)`.
    SingUotV2,
    /// Ecosystem extension: `sing-uot` v1 (`sp.udp-over-tcp.arpa`) over `Connect(0x01)`.
    SingUotV1,
}

/// Node-level QUIC transport tuning for `protocol: "tuic"` inbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TuicInboundQuicPlan {
    pub max_idle_timeout_secs: NonZeroU32,
    pub max_incoming_streams: u32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub disable_stateless_reset: bool,
    pub gso: bool,
}

impl Default for TuicInboundQuicPlan {
    fn default() -> Self {
        Self {
            max_idle_timeout_secs: DEFAULT_TUIC_IDLE_TIMEOUT_SECS,
            max_incoming_streams: DEFAULT_MAX_INCOMING_STREAMS,
            windows: NativeQuicWindowPlan::default(),
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            disable_stateless_reset: false,
            gso: true,
        }
    }
}

/// Node-level QUIC transport tuning for `protocol: "tuic"` outbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TuicOutboundQuicPlan {
    pub keep_alive_secs: u32,
    pub max_idle_timeout_secs: NonZeroU32,
    pub max_open_streams: u32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub gso: bool,
}

impl Default for TuicOutboundQuicPlan {
    fn default() -> Self {
        Self {
            keep_alive_secs: 0,
            max_idle_timeout_secs: DEFAULT_TUIC_IDLE_TIMEOUT_SECS,
            max_open_streams: 0,
            windows: NativeQuicWindowPlan::default(),
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            gso: true,
        }
    }
}

/// One validated `protocol: "tuic"` inbound account.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeTuicInboundUser {
    uuid: [u8; 16],
    password: Zeroizing<Box<str>>,
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
}

impl NativeTuicInboundUser {
    #[must_use]
    pub fn from_validated(validated: TuicLiveUserValidated) -> Self {
        Self {
            uuid: validated.uuid,
            password: validated.password,
            account_id: validated.account_id,
            name: validated.name,
            control: validated.control,
        }
    }

    #[must_use]
    pub const fn uuid(&self) -> [u8; 16] {
        self.uuid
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
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeTuicInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeTuicInboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Raw API input for adding one TUIC inbound account at runtime (`general.api`).
#[derive(Clone, Copy)]
pub struct TuicLiveUserInput<'a> {
    pub raw_uuid: &'a str,
    pub password: &'a str,
    pub name: &'a str,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated TUIC inbound account ready for live API insertion.
#[derive(Clone, Eq, PartialEq)]
pub struct TuicLiveUserValidated {
    pub uuid: [u8; 16],
    pub password: Zeroizing<Box<str>>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub warnings: Vec<String>,
}

impl fmt::Debug for TuicLiveUserValidated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicLiveUserValidated")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validates live display `name` against existing UUIDs in the same TUIC inbound.
///
/// # Errors
/// Returns an error if `name` contains NUL bytes or collides with any other user's decoded UUID.
pub fn validate_tuic_live_name(
    name: &str,
    self_uuid: Option<[u8; 16]>,
    existing_uuids: &[[u8; 16]],
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if name.contains('\0') {
        return Err("TUIC user name cannot contain NUL bytes".to_owned());
    }
    if let Some(name_uuid) = decode_uuid(name) {
        if existing_uuids
            .iter()
            .any(|other| *other == name_uuid && self_uuid != Some(*other))
        {
            return Err("TUIC display name matches another account's UUID".to_owned());
        }
        warnings.push(
            "a UUID-shaped TUIC user name is only matched as a display name".to_owned(),
        );
    }
    Ok(())
}

/// Validates one dynamically added TUIC inbound user against TUIC schema, UUID uniqueness,
/// UUID-vs-name namespace isolation, time-window, and connection policy rules.
///
/// # Errors
/// Returns a concise redacted error string if validation fails.
pub fn validate_tuic_live_user(
    input: &TuicLiveUserInput<'_>,
    existing_uuids: &[[u8; 16]],
    existing_names: &[Box<str>],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<TuicLiveUserValidated, String> {
    let mut cfg_warnings = Vec::new();
    let uuid = strict_tuic_uuid(input.raw_uuid, "$.uuid", &mut cfg_warnings)
        .map_err(|e| e.to_string())?;
    if existing_uuids.contains(&uuid) {
        return Err("duplicate decoded TUIC UUID".to_owned());
    }
    let uuid_text = format_canonical_tuic_uuid(&uuid);
    for name in existing_names {
        if let Some(other_uuid) = decode_uuid(name)
            && other_uuid == uuid
        {
            return Err("TUIC UUID matches another account's display name".to_owned());
        }
        let _ = &uuid_text;
    }
    let mut warnings: Vec<String> = cfg_warnings
        .into_iter()
        .map(|w| w.message.into_owned())
        .collect();
    validate_tuic_live_name(input.name, Some(uuid), existing_uuids, &mut warnings)?;
    if input.password.is_empty() || input.password.bytes().all(|b| b.is_ascii_whitespace()) {
        warnings.push(
            "TUIC user has an empty or whitespace-only password; configure a non-empty secret outside isolated tests".to_owned(),
        );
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
    Ok(TuicLiveUserValidated {
        uuid,
        password: Zeroizing::new(input.password.into()),
        account_id: tuic_account_id(&uuid),
        name: input.name.into(),
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
        warnings,
    })
}

/// Validated `protocol: "tuic"` inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTuicInboundPlan {
    users: Box<[NativeTuicInboundUser]>,
    congestion: NativeQuicCongestion,
    auth_timeout_secs: u64,
    zero_rtt_handshake: bool,
    heartbeat_secs: Option<u64>,
    udp_relay: bool,
    udp_idle_timeout_secs: u64,
    explicit_udp_idle_timeout_secs: Option<u64>,
    udp_nat: super::tun::NativeTunUdpNatPlan,
    max_udp_payload_bytes: Option<u16>,
    quic: TuicInboundQuicPlan,
    tls: RawTlsServerPlan,
    handshake_timeout_secs: Option<u64>,
}

impl NativeTuicInboundPlan {
    #[must_use]
    pub fn users(&self) -> &[NativeTuicInboundUser] {
        &self.users
    }

    #[must_use]
    pub const fn congestion(&self) -> NativeQuicCongestion {
        self.congestion
    }

    #[must_use]
    pub const fn auth_timeout_secs(&self) -> u64 {
        self.auth_timeout_secs
    }

    #[must_use]
    pub const fn zero_rtt_handshake(&self) -> bool {
        self.zero_rtt_handshake
    }

    #[must_use]
    pub const fn heartbeat_secs(&self) -> u64 {
        match self.heartbeat_secs {
            Some(secs) => secs,
            None => DEFAULT_HEARTBEAT_SECS,
        }
    }

    #[must_use]
    pub const fn heartbeat_explicit(&self) -> bool {
        self.heartbeat_secs.is_some()
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_idle_timeout_secs(&self) -> u64 {
        self.udp_idle_timeout_secs
    }

    #[must_use]
    pub const fn explicit_udp_idle_timeout_secs(&self) -> Option<u64> {
        self.explicit_udp_idle_timeout_secs
    }

    #[must_use]
    pub const fn udp_nat(&self) -> super::tun::NativeTunUdpNatPlan {
        self.udp_nat
    }

    #[must_use]
    pub const fn max_udp_payload_bytes(&self) -> Option<u16> {
        self.max_udp_payload_bytes
    }

    #[must_use]
    pub const fn quic(&self) -> TuicInboundQuicPlan {
        self.quic
    }

    #[must_use]
    pub const fn tls(&self) -> &RawTlsServerPlan {
        &self.tls
    }

    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }
}

/// Server endpoint (`address`, `port`) for `protocol: "tuic"` outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuicServerEndpoint {
    pub address: AddressPlan,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TuicOutboundFlags(u8);

impl TuicOutboundFlags {
    const TCP_RELAY: u8 = 1 << 0;
    const UDP_RELAY: u8 = 1 << 1;
    const ZERO_RTT_HANDSHAKE: u8 = 1 << 2;
    const SESSION_TICKETS: u8 = 1 << 3;
    const DISABLE_SNI: u8 = 1 << 4;

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

#[derive(Clone, Eq, PartialEq)]
struct NativeTuicOutboundInner {
    endpoint: TuicServerEndpoint,
    discovery: Option<crate::ServerDiscoveryPlan>,
    uuid: [u8; 16],
    password: Zeroizing<Box<str>>,
    flags: TuicOutboundFlags,
    udp_encoding: TuicUdpEncoding,
    congestion: NativeQuicCongestion,
    heartbeat_secs: Option<u64>,
    max_udp_payload_bytes: Option<u16>,
    hopping: Option<NativeQuicHoppingPlan>,
    quic: TuicOutboundQuicPlan,
    tls: NativeRemoteTlsPlan,
    handshake_timeout_secs: Option<u64>,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
}

/// Validated `protocol: "tuic"` outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeTuicOutboundPlan {
    udp_association_mode: super::tun::UdpAssociationMode,
    inner: Box<NativeTuicOutboundInner>,
}

impl fmt::Debug for NativeTuicOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeTuicOutboundPlan")
            .field("endpoint", &self.inner.endpoint)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("tcp_relay", &self.tcp_relay())
            .field("udp_relay", &self.udp_relay())
            .field("udp_encoding", &self.inner.udp_encoding)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("congestion", &self.inner.congestion)
            .field("zero_rtt_handshake", &self.zero_rtt_handshake())
            .field("heartbeat_secs", &self.inner.heartbeat_secs)
            .field("max_udp_payload_bytes", &self.inner.max_udp_payload_bytes)
            .field("hopping", &self.inner.hopping)
            .field("quic", &self.inner.quic)
            .field("tls", &self.inner.tls)
            .field("session_tickets", &self.session_tickets())
            .field("disable_sni", &self.disable_sni())
            .field("handshake_timeout_secs", &self.inner.handshake_timeout_secs)
            .field("domain_resolver", &self.inner.domain_resolver)
            .field("dial_sources", &self.inner.dial_sources)
            .finish_non_exhaustive()
    }
}

impl NativeTuicOutboundPlan {
    #[must_use]
    pub fn endpoint(&self) -> &TuicServerEndpoint {
        &self.inner.endpoint
    }

    #[must_use]
    pub fn direct_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        match &self.inner.hopping {
            Some(h) if !h.ips.is_empty() || !h.ports.is_empty() => None,
            _ => Some((&self.inner.endpoint.address, self.inner.endpoint.port)),
        }
    }

    #[must_use]
    pub fn uuid(&self) -> [u8; 16] {
        self.inner.uuid
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.inner.password
    }

    #[must_use]
    pub fn tcp_relay(&self) -> bool {
        self.inner.flags.has(TuicOutboundFlags::TCP_RELAY)
    }

    #[must_use]
    pub fn udp_relay(&self) -> bool {
        self.inner.flags.has(TuicOutboundFlags::UDP_RELAY)
    }

    #[must_use]
    pub fn udp_encoding(&self) -> TuicUdpEncoding {
        self.inner.udp_encoding
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub fn congestion(&self) -> NativeQuicCongestion {
        self.inner.congestion
    }

    #[must_use]
    pub fn zero_rtt_handshake(&self) -> bool {
        self.inner.flags.has(TuicOutboundFlags::ZERO_RTT_HANDSHAKE)
    }

    #[must_use]
    pub fn heartbeat_secs(&self) -> u64 {
        self.inner.heartbeat_secs.unwrap_or(DEFAULT_HEARTBEAT_SECS)
    }

    #[must_use]
    pub fn heartbeat_explicit(&self) -> bool {
        self.inner.heartbeat_secs.is_some()
    }

    #[must_use]
    pub fn max_udp_payload_bytes(&self) -> Option<u16> {
        self.inner.max_udp_payload_bytes
    }

    #[must_use]
    pub fn hopping(&self) -> Option<&NativeQuicHoppingPlan> {
        self.inner.hopping.as_ref()
    }

    #[must_use]
    pub fn quic(&self) -> TuicOutboundQuicPlan {
        self.inner.quic
    }

    #[must_use]
    pub fn tls(&self) -> &NativeRemoteTlsPlan {
        &self.inner.tls
    }

    #[must_use]
    pub fn session_tickets(&self) -> bool {
        self.inner.flags.has(TuicOutboundFlags::SESSION_TICKETS)
    }

    #[must_use]
    pub fn disable_sni(&self) -> bool {
        self.inner.flags.has(TuicOutboundFlags::DISABLE_SNI)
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
}

fn reject_forbidden_tunnel_fields(object: &mut JsonObject, role: &str) -> Result<(), ConfigError> {
    for field in ["transport", "multiplex"] {
        if object.get_exact(field).is_some() {
            return Err(invalid(
                object.field_path(field),
                if role == "inbound" {
                    "tuic inbound does not accept transport or multiplex"
                } else {
                    "tuic outbound does not accept transport or multiplex"
                },
            ));
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "validates TUIC inbound TLS 1.3 ALPN, PQ key-exchange compatibility, and server certificates together"
)]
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
        return Err(invalid(sec_type_path, "tuic requires security.type \"tls\""));
    }

    let alpn_path = settings.field_path("alpn");
    let alpn_value = match settings.take_exact("alpn") {
        None => Value::Array(vec![Value::from("h3")]),
        Some(Value::Array(tokens)) => {
            if tokens.is_empty() {
                warnings.push(ConfigWarning {
                    path: alpn_path.clone(),
                    message: "TUIC inbound with empty ALPN [] omits RFC 9001 ALPN negotiation (use only for compatibility with EAimTY/tuic-client 1.0.0 without ALPN)".into(),
                });
                Value::Array(Vec::new())
            } else {
                if tokens.len() > 16 {
                    return Err(invalid(alpn_path, "ALPN list cannot contain more than 16 tokens"));
                }
                let mut seen = HashSet::with_capacity(tokens.len());
                for (idx, entry) in tokens.iter().enumerate() {
                    let ep = format!("{alpn_path}[{idx}]");
                    let tok = entry
                        .as_str()
                        .ok_or_else(|| wrong_type(&ep, "string"))?;
                    if tok.is_empty()
                        || tok.len() > 255
                        || tok.bytes().any(|b| b <= b' ' || b == 0x7f)
                        || !seen.insert(tok.to_owned())
                    {
                        return Err(invalid(ep, "invalid or duplicate TUIC ALPN protocol token"));
                    }
                }
                Value::Array(tokens)
            }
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
            return Err(invalid(
                max_ver_path,
                "tuic requires TLS maxVersion >= \"1.3\"",
            ));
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
        .ok_or_else(|| invalid(err_path, "compiled TUIC server TLS plan missing"))?;
    Ok((raw_server, handshake_timeout_secs))
}

fn parse_inbound_users(
    settings: &mut JsonObject,
    fallback_warn_path: &str,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Box<[NativeTuicInboundUser]>, ConfigError> {
    let explicit_users = settings.get_exact("users").is_some();
    let users_path = settings.field_path("users");
    let raw_users = if explicit_users {
        take_array(settings, "users")?
    } else {
        Vec::new()
    };
    if raw_users.is_empty() {
        warnings.push(ConfigWarning {
            path: if explicit_users {
                users_path
            } else {
                fallback_warn_path.to_owned()
            },
            message: "tuic inbound has no configured users; all connections will fail authentication until users are added via API".into(),
        });
        return Ok(Box::new([]));
    }

    let mut ids: HashMap<[u8; 16], usize> = HashMap::with_capacity(raw_users.len());
    let mut staged = Vec::with_capacity(raw_users.len());
    for (idx, item) in raw_users.into_iter().enumerate() {
        let user_path = format!("{users_path}[{idx}]");
        let mut obj = JsonObject::from_value(item, user_path.clone())?;
        let uuid_path = obj.field_path("uuid");
        let raw_uuid = Zeroizing::new(required_string(&mut obj, "uuid")?);
        let uuid = strict_tuic_uuid(&raw_uuid, &uuid_path, warnings)?;
        if ids.insert(uuid, idx).is_some() {
            return Err(invalid(&uuid_path, "duplicate decoded TUIC UUID"));
        }

        let pw_path = obj.field_path("password");
        let raw_pw = optional_string(&mut obj, "password")?.unwrap_or_default();
        if raw_pw.is_empty() || raw_pw.bytes().all(|b| b.is_ascii_whitespace()) {
            warnings.push(ConfigWarning {
                path: pw_path,
                message: "TUIC user uses an empty or whitespace-only password; set a non-empty password outside local tests".into(),
            });
        }

        let name_path = obj.field_path("name");
        let name = optional_string(&mut obj, "name")?.unwrap_or_default();
        if name.contains('\0') {
            return Err(invalid(&name_path, "tuic user name cannot contain NUL bytes"));
        }

        let control = parse_account_control(&mut obj, policy_refs, startup_now_ms, warnings)?;
        obj.finish()?;
        staged.push((uuid, raw_pw, name, control, user_path));
    }

    let mut users = Vec::with_capacity(staged.len());
    for (idx, (uuid, raw_pw, name, control, user_path)) in staged.into_iter().enumerate() {
        if let Some(name_uuid) = decode_uuid(&name) {
            let name_path = format!("{user_path}.name");
            if ids.get(&name_uuid).is_some_and(|other| *other != idx) {
                return Err(invalid(
                    &name_path,
                    "TUIC display name matches another account's UUID",
                ));
            }
            warnings.push(ConfigWarning {
                path: name_path,
                message: "a UUID-shaped TUIC user name is only matched as a display name".into(),
            });
        }
        users.push(NativeTuicInboundUser {
            uuid,
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            account_id: tuic_account_id(&uuid),
            name: name.into_boxed_str(),
            control,
        });
    }
    Ok(users.into_boxed_slice())
}

fn parse_inbound_quic(
    mut quic: JsonObject,
    limits: GeneralLimits,
    general_quic: NativeQuicGeneralPlan,
) -> Result<TuicInboundQuicPlan, ConfigError> {
    let spec = QuicNodeSpec::hysteria2();
    let max_idle_timeout_secs = take_idle_timeout(&mut quic, spec)?;
    let max_streams_path = quic.field_path("maxIncomingStreams");
    let max_incoming_streams = match quic.take_exact("maxIncomingStreams") {
        None => DEFAULT_MAX_INCOMING_STREAMS,
        Some(val) => u32::try_from(integer(&max_streams_path, &val)?)
            .ok()
            .filter(|&v| v >= MIN_MAX_INCOMING_STREAMS)
            .ok_or_else(|| invalid(max_streams_path, "maxIncomingStreams must be at least 8"))?,
    };
    let windows = parse_windows(&mut quic, limits.quic)?;
    let initial_packet_size_bytes = parse_initial_packet_size(&mut quic)?;
    let disable_path_mtu_discovery =
        optional_bool(&mut quic, "disablePathMtuDiscovery")?.unwrap_or(false);
    let disable_stateless_reset =
        optional_bool(&mut quic, "disableStatelessReset")?.unwrap_or(false);
    let gso = parse_node_gso(&mut quic, general_quic)?;
    quic.finish()?;
    Ok(TuicInboundQuicPlan {
        max_idle_timeout_secs,
        max_incoming_streams,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        disable_stateless_reset,
        gso,
    })
}

fn parse_outbound_quic(
    mut quic: JsonObject,
    limits: GeneralLimits,
    general_quic: NativeQuicGeneralPlan,
) -> Result<TuicOutboundQuicPlan, ConfigError> {
    let spec = QuicNodeSpec::hysteria2();
    let max_idle_timeout_secs = take_idle_timeout(&mut quic, spec)?;
    let ka_path = quic.field_path("keepAliveSecs");
    let keep_alive_secs = match quic.take_exact("keepAliveSecs") {
        None => 0_u32,
        Some(val) => u32::try_from(integer(&ka_path, &val)?)
            .map_err(|_| invalid(&ka_path, "keepAliveSecs must be a non-negative integer"))?,
    };
    if keep_alive_secs > 0 && keep_alive_secs >= max_idle_timeout_secs.get() {
        return Err(invalid(
            &ka_path,
            "keepAliveSecs must be less than quic.maxIdleTimeoutSecs",
        ));
    }
    let mos_path = quic.field_path("maxOpenStreams");
    let max_open_streams = match quic.take_exact("maxOpenStreams") {
        None => 0_u32,
        Some(val) => u32::try_from(integer(&mos_path, &val)?)
            .map_err(|_| invalid(&mos_path, "maxOpenStreams must be a non-negative integer"))?,
    };
    let windows = parse_windows(&mut quic, limits.quic)?;
    let initial_packet_size_bytes = parse_initial_packet_size(&mut quic)?;
    let disable_path_mtu_discovery =
        optional_bool(&mut quic, "disablePathMtuDiscovery")?.unwrap_or(false);
    let gso = parse_node_gso(&mut quic, general_quic)?;
    quic.finish()?;
    Ok(TuicOutboundQuicPlan {
        keep_alive_secs,
        max_idle_timeout_secs,
        max_open_streams,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        gso,
    })
}

fn parse_heartbeat_secs(
    settings: &mut JsonObject,
    max_idle_timeout_secs: u32,
) -> Result<Option<u64>, ConfigError> {
    let path = settings.field_path("heartbeatSecs");
    let Some(value) = settings.take_exact("heartbeatSecs") else {
        return Ok(None);
    };
    let secs = integer(&path, &value)?;
    if secs > MAX_HEARTBEAT_SECS {
        return Err(invalid(&path, "heartbeatSecs must be 0 or in 1..=60"));
    }
    if secs > 0 && secs >= u64::from(max_idle_timeout_secs) {
        return Err(invalid(
            &path,
            "non-zero heartbeatSecs must be strictly less than quic.maxIdleTimeoutSecs",
        ));
    }
    Ok(Some(secs))
}

/// Parses one native JSON `protocol: "tuic"` inbound.
#[allow(
    clippy::too_many_lines,
    reason = "native TUIC inbound parser validates TLS, users, congestion, QUIC tuning, heartbeat, and UDP relay policy in one pass"
)]
pub(super) fn parse_inbound(
    inbound: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<NativeTuicInboundPlan, ConfigError> {
    let super::inbounds::InboundProtocolCtx {
        certificates,
        policy_refs,
        limits,
        general_quic,
        startup_now_ms,
        default_udp_nat,
        warnings,
        ..
    } = ctx;
    let limits = *limits;
    let general_quic = *general_quic;
    let startup_now_ms = *startup_now_ms;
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

    let congestion = take_object(&mut settings, "congestion")?
        .map(|obj| parse_congestion(obj, false))
        .transpose()?
        .unwrap_or_else(default_tuic_congestion);

    let auth_path = settings.field_path("authTimeoutSecs");
    let auth_timeout_secs = match settings.take_exact("authTimeoutSecs") {
        None => DEFAULT_AUTH_TIMEOUT_SECS,
        Some(val) => {
            let secs = integer(&auth_path, &val)?;
            if !(MIN_AUTH_TIMEOUT_SECS..=MAX_AUTH_TIMEOUT_SECS).contains(&secs) {
                return Err(invalid(auth_path, "authTimeoutSecs must be in 1..=60"));
            }
            secs
        }
    };
    let zero_rtt_handshake =
        optional_bool(&mut settings, "zeroRttHandshake")?.unwrap_or(false);

    let quic = take_object(&mut settings, "quic")?
        .map(|obj| parse_inbound_quic(obj, limits, general_quic))
        .transpose()?
        .unwrap_or(TuicInboundQuicPlan {
            gso: general_quic.gso,
            ..TuicInboundQuicPlan::default()
        });

    let heartbeat_secs = parse_heartbeat_secs(&mut settings, quic.max_idle_timeout_secs.get())?;

    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let idle_path = settings.field_path("udpIdleTimeoutSecs");
    let explicit_idle = settings.get_exact("udpIdleTimeoutSecs").is_some();
    let explicit_udp_idle_timeout_secs = match settings.take_exact("udpIdleTimeoutSecs") {
        None => None,
        Some(val) => {
            let secs = integer(&idle_path, &val)?;
            if !(MIN_UDP_IDLE_TIMEOUT_SECS..=MAX_UDP_IDLE_TIMEOUT_SECS).contains(&secs) {
                return Err(invalid(&idle_path, "udpIdleTimeoutSecs must be in 2..=600"));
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
        "tuic settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;

    let payload_path = settings.field_path("maxUdpPayloadBytes");
    let max_udp_payload_bytes = match settings.take_exact("maxUdpPayloadBytes") {
        None => None,
        Some(val) => {
            let n = u16::try_from(integer(&payload_path, &val)?)
                .ok()
                .filter(|&v| v >= MIN_UDP_PAYLOAD_BYTES)
                .ok_or_else(|| invalid(&payload_path, "maxUdpPayloadBytes must be in 256..=65535"))?;
            if udp_relay {
                Some(n)
            } else {
                warnings.push(ConfigWarning {
                    path: payload_path,
                    message: "maxUdpPayloadBytes is ignored when udpRelay is false".into(),
                });
                None
            }
        }
    };

    settings.finish()?;
    Ok(NativeTuicInboundPlan {
        users,
        congestion,
        auth_timeout_secs,
        zero_rtt_handshake,
        heartbeat_secs,
        udp_relay,
        udp_idle_timeout_secs,
        explicit_udp_idle_timeout_secs,
        udp_nat,
        max_udp_payload_bytes,
        quic,
        tls,
        handshake_timeout_secs,
    })
}

fn parse_outbound_endpoint_and_hopping(
    object: &mut JsonObject,
    hopping_val: Option<&Value>,
    hopping_path: &str,
) -> Result<(TuicServerEndpoint, Option<crate::ServerDiscoveryPlan>), ConfigError> {
    let peek = hopping_val
        .map(|val| peek_hopping_value(val, hopping_path.to_owned()))
        .transpose()?;
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        false,
        "tuic outbound does not support server.unixPath",
        peek.as_ref(),
        crate::TunHostPlatform::Linux,
    )?;
    match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => Ok((TuicServerEndpoint { address, port }, discovery)),
        crate::OutboundServerEndpointPlan::Unix { .. } => {
            unreachable!("unixPath rejected when allow_unix is false")
        }
    }
}

/// Parses one native JSON `protocol: "tuic"` outbound.
#[allow(
    clippy::too_many_lines,
    reason = "native TUIC outbound parser validates endpoint, hopping, TLS, auth, QUIC tuning, and UDP encoding in one pass"
)]
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    ctx: &mut super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<NativeTuicOutboundPlan, ConfigError> {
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
    let hopping_path = settings.field_path("hopping");
    let hopping_preview = settings.get_exact("hopping").cloned();
    let (endpoint, discovery) = parse_outbound_endpoint_and_hopping(
        object,
        hopping_preview.as_ref(),
        &hopping_path,
    )?;
    let has_hopping_ips = hopping_preview
        .as_ref()
        .and_then(|v| v.get("ips"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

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
            "tuic outbound requires security.type \"tls\"",
        ));
    }

    let session_tickets = optional_bool(&mut tls_settings, "sessionTickets")?.unwrap_or(true);
    let default_sni = if has_hopping_ips {
        None
    } else {
        match &endpoint.address {
            AddressPlan::Domain(domain) => Some(domain.as_str()),
            AddressPlan::Ip(_) => None,
        }
    };
    let cert_dir = certificates.directory().map(Path::to_path_buf);
    let parsed_tls = parse_client_tls_with_options(
        tls_settings,
        certificates,
        cert_dir.as_deref(),
        Some(dns),
        ClientTlsParseOptions {
            locked_alpn: None,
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
    if parsed_tls
        .tls
        .alpn
        .as_ref()
        .is_some_and(|list| list.is_empty())
    {
        warnings.push(ConfigWarning {
            path: format!("{tls_settings_path}.alpn"),
            message: "TUIC outbound with empty ALPN [] omits RFC 9001 ALPN negotiation (use only to connect to EAimTY/tuic-server 1.0.0 without ALPN)".into(),
        });
    }
    if parsed_tls.tls.insecure {
        warnings.push(ConfigWarning {
            path: format!("{tls_settings_path}.insecure"),
            message: "high severity: tuic outbound disables TLS certificate verification".into(),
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
            &tls_settings_path,
            "hopping.ips with insecure: false requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
        ));
    }

    let uuid_path = settings.field_path("uuid");
    let raw_uuid = Zeroizing::new(required_string(&mut settings, "uuid")?);
    let uuid = strict_tuic_uuid(&raw_uuid, &uuid_path, warnings)?;
    let raw_pw = optional_string(&mut settings, "password")?.unwrap_or_default();

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay_path = settings.field_path("udpRelay");
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &udp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let udp_enc_path = settings.field_path("udpEncoding");
    let raw_udp_enc = optional_string(&mut settings, "udpEncoding")?;
    let udp_encoding = match (udp_relay, raw_udp_enc.as_deref()) {
        (false, Some(_)) => {
            return Err(invalid(
                &udp_enc_path,
                "udpEncoding requires udpRelay to be enabled",
            ));
        }
        (_, None | Some("native")) => TuicUdpEncoding::Native,
        (_, Some("quic")) => TuicUdpEncoding::Quic,
        (_, Some("sing-UoTv2")) => TuicUdpEncoding::SingUotV2,
        (_, Some("sing-UoTv1")) => TuicUdpEncoding::SingUotV1,
        (_, Some(_)) => {
            return Err(invalid(
                &udp_enc_path,
                "supported tuic udpEncoding modes are native, quic, sing-UoTv2, and sing-UoTv1",
            ));
        }
    };

    let congestion = take_object(&mut settings, "congestion")?
        .map(|obj| parse_congestion(obj, false))
        .transpose()?
        .unwrap_or_else(default_tuic_congestion);

    let chrome_parrot_active = parsed_tls.tls.fingerprint == Some(BrowserFingerprint::Chrome133);
    let zero_rtt_path = settings.field_path("zeroRttHandshake");
    let zero_rtt_handshake =
        optional_bool(&mut settings, "zeroRttHandshake")?.unwrap_or(false);
    if zero_rtt_handshake && chrome_parrot_active {
        warnings.push(ConfigWarning {
            path: zero_rtt_path,
            message: "Chrome QUIC Parrot (fingerprint: \"chrome\") disables TLS session resumption and 0-RTT early data; zeroRttHandshake will not engage".into(),
        });
    } else if zero_rtt_handshake && !session_tickets {
        warnings.push(ConfigWarning {
            path: zero_rtt_path,
            message: "zeroRttHandshake requires security.settings.sessionTickets: true to reuse TLS PSKs; 0-RTT early data will not engage while sessionTickets is false".into(),
        });
    }

    let quic_path = settings.field_path("quic");
    let quic = take_object(&mut settings, "quic")?
        .map(|obj| {
            if chrome_parrot_active {
                let mask = detect_chrome_parrot_overridden_quic_mask(&obj, true);
                if let Some(message) = chrome_parrot_overridden_warning_message(mask) {
                    warnings.push(ConfigWarning {
                        path: quic_path.clone(),
                        message: message.into(),
                    });
                }
            }
            parse_outbound_quic(obj, limits, general_quic)
        })
        .transpose()?
        .unwrap_or(TuicOutboundQuicPlan {
            gso: general_quic.gso,
            ..TuicOutboundQuicPlan::default()
        });

    let heartbeat_secs = parse_heartbeat_secs(&mut settings, quic.max_idle_timeout_secs.get())?;

    let payload_path = settings.field_path("maxUdpPayloadBytes");
    let max_udp_payload_bytes = match settings.take_exact("maxUdpPayloadBytes") {
        None => None,
        Some(val) => {
            let n = u16::try_from(integer(&payload_path, &val)?)
                .ok()
                .filter(|&v| v >= MIN_UDP_PAYLOAD_BYTES)
                .ok_or_else(|| invalid(&payload_path, "maxUdpPayloadBytes must be in 256..=65535"))?;
            if udp_relay && udp_encoding == TuicUdpEncoding::Native {
                Some(n)
            } else {
                warnings.push(ConfigWarning {
                    path: payload_path,
                    message: "maxUdpPayloadBytes is ignored unless udpRelay is true and udpEncoding is \"native\"".into(),
                });
                None
            }
        }
    };

    let hopping = take_object(&mut settings, "hopping")?
        .map(|obj| parse_hopping(obj, Some(dial_sources)))
        .transpose()?;
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;

    settings.finish()?;
    let mut flags = 0u8;
    if tcp_relay {
        flags |= TuicOutboundFlags::TCP_RELAY;
    }
    if udp_relay {
        flags |= TuicOutboundFlags::UDP_RELAY;
    }
    if zero_rtt_handshake {
        flags |= TuicOutboundFlags::ZERO_RTT_HANDSHAKE;
    }
    if session_tickets {
        flags |= TuicOutboundFlags::SESSION_TICKETS;
    }
    if parsed_tls.disable_sni {
        flags |= TuicOutboundFlags::DISABLE_SNI;
    }

    Ok(NativeTuicOutboundPlan {
        udp_association_mode,
        inner: Box::new(NativeTuicOutboundInner {
            endpoint,
            discovery,
            uuid,
            password: Zeroizing::new(raw_pw.into_boxed_str()),
            flags: TuicOutboundFlags(flags),
            udp_encoding,
            congestion,
            heartbeat_secs,
            max_udp_payload_bytes,
            hopping,
            quic,
            tls: parsed_tls.tls,
            handshake_timeout_secs,
            domain_resolver,
            dial_sources,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InboundProtocolPlan, OutboundProtocolPlan, parse_native_config_json};

    fn test_cert_key_pems() -> (String, String) {
        (
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned(),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned(),
        )
    }

    const UUID1: &str = "11111111-1111-4111-8111-111111111111";
    const UUID2: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn tuic_account_id_redacted_and_deterministic() {
        let id = decode_uuid(UUID1).unwrap();
        let aid = tuic_account_id(&id);
        assert!(aid.starts_with("tuic:"));
        assert_eq!(aid.len(), 17);
        assert_eq!(aid, tuic_account_id(&id));
        assert!(!aid.contains("11111111"));
    }

    #[test]
    fn tuic_inbound_outbound_validation_and_warnings() {
        let (cert_pem, key_pem) = test_cert_key_pems();
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "tuic-in",
                    "protocol": "tuic",
                    "listen": {"address": "127.0.0.1", "port": 14433},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {
                        "users": [
                            {"uuid": UUID1, "password": "secret", "name": "alice"},
                            {"uuid": UUID2}
                        ]
                    }
                },
                {
                    "tag": "tuic-empty-alpn",
                    "protocol": "tuic",
                    "listen": {"address": "127.0.0.1", "port": 14434},
                    "security": {"type": "tls", "settings": {"alpn": [], "certificates": [{"cert": cert_pem, "key": key_pem}]}}
                }
            ],
            "outbound": [
                {
                    "tag": "tuic-out",
                    "protocol": "tuic",
                    "server": {"address": "127.0.0.1", "port": 14433},
                    "security": {"type": "tls", "settings": {"disableSni": true, "verifyServerNames": ["tuic.example"], "alpn": []}},
                    "settings": {
                        "uuid": UUID1,
                        "udpEncoding": "sing-UoTv2",
                        "quic": {"maxOpenStreams": 64, "keepAliveSecs": 5}
                    }
                }
            ],
            "route": {"final": "tuic-out"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let InboundProtocolPlan::Tuic(in0) = plan.inbounds()[0].protocol() else { panic!() };
        assert_eq!(in0.tls().alpn().len(), 1);
        assert_eq!(in0.tls().alpn()[0].as_ref(), "h3");
        assert_eq!(in0.users().len(), 2);
        assert_eq!(in0.users()[1].password(), "");
        assert_eq!(in0.auth_timeout_secs(), 3);
        assert_eq!(in0.heartbeat_secs(), 10);
        assert!(!in0.heartbeat_explicit());
        assert_eq!(in0.udp_idle_timeout_secs(), 60);

        let InboundProtocolPlan::Tuic(in1) = plan.inbounds()[1].protocol() else { panic!() };
        assert_eq!(in1.tls().alpn(), &[] as &[Box<str>]);
        assert_eq!(in1.users(), &[]);

        let OutboundProtocolPlan::Tuic(out0) = plan.outbounds()[0].protocol() else { panic!() };
        assert!(out0.disable_sni());
        assert_eq!(out0.udp_encoding(), TuicUdpEncoding::SingUotV2);
        assert_eq!(out0.quic().max_open_streams, 64);
        assert_eq!(out0.quic().keep_alive_secs, 5);
        assert!(!out0.heartbeat_explicit(), "QUIC PING does not set TUIC heartbeat timing");
        for seconds in [0, 4] {
            let mut configured = cfg.clone();
            configured["outbound"][0]["settings"]["heartbeatSecs"] = serde_json::json!(seconds);
            let parsed = parse_native_config_json(&configured.to_string()).expect("heartbeat override");
            let OutboundProtocolPlan::Tuic(value) = parsed.outbounds()[0].protocol() else {
                panic!("TUIC outbound expected")
            };
            assert!(value.heartbeat_explicit());
            assert_eq!(value.heartbeat_secs(), seconds);
        }
        assert!(out0.tls().alpn.as_ref().is_some_and(|a| a.is_empty()));
        assert!(plan.warnings().iter().any(|w| w.message.contains("RFC 9001")));
    }

    #[test]
    fn tuic_rejects_invalid_combinations() {
        let (cert_pem, key_pem) = test_cert_key_pems();
        for (bad, needle) in [
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "t", "protocol": "tuic",
                        "listen": {"address": "127.0.0.1", "port": 14435},
                        "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                        "settings": {"users": [{"uuid": "short-password"}]}
                    }],
                    "outbound": [{"tag": "d", "protocol": "direct"}],
                    "route": {"final": "d"}
                }),
                "invalid TUIC UUID",
            ),
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "t", "protocol": "tuic",
                        "listen": {"address": "127.0.0.1", "port": 14435},
                        "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                        "settings": {"users": [{"uuid": "URN:UUID:11111111-1111-4111-8111-111111111111"}]}
                    }],
                    "outbound": [{"tag": "d", "protocol": "direct"}],
                    "route": {"final": "d"}
                }),
                "invalid TUIC UUID",
            ),
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "t", "protocol": "tuic",
                        "listen": {"address": "127.0.0.1", "port": 14435},
                        "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                        "settings": {"users": [{"uuid": "00000000000000000000000000000000"}]}
                    }],
                    "outbound": [{"tag": "d", "protocol": "direct"}],
                    "route": {"final": "d"}
                }),
                "reserved TUIC UUID",
            ),
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "t", "protocol": "tuic",
                        "listen": {"address": "127.0.0.1", "port": 14435},
                        "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                        "settings": {"users": [{"uuid": UUID1, "name": UUID2}, {"uuid": UUID2, "name": "alice"}]}
                    }],
                    "outbound": [{"tag": "d", "protocol": "direct"}],
                    "route": {"final": "d"}
                }),
                "matches another account",
            ),
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
                    "outbound": [{
                        "tag": "o", "protocol": "tuic",
                        "server": {"address": "127.0.0.1", "port": 14433},
                        "security": {"type": "tls", "settings": {"insecure": true}},
                        "settings": {"uuid": UUID1, "heartbeatSecs": 30, "quic": {"maxIdleTimeoutSecs": 30}}
                    }],
                    "route": {"final": "o"}
                }),
                "heartbeatSecs",
            ),
            (
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
                    "outbound": [{
                        "tag": "o", "protocol": "tuic",
                        "server": {"address": "127.0.0.1", "port": 14433},
                        "security": {"type": "tls", "settings": {"insecure": true}},
                        "settings": {"uuid": UUID1, "udpRelay": false, "udpEncoding": "quic"}
                    }],
                    "route": {"final": "o"}
                }),
                "udpRelay",
            ),
        ] {
            let err = parse_native_config_json(&bad.to_string()).unwrap_err();
            assert!(err.to_string().contains(needle), "err={err} needle={needle}");
        }
    }

    #[test]
    fn tuic_accepts_32hex_braced_and_urn_uuids_with_warning() {
        let (cert_pem, key_pem) = test_cert_key_pems();
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "t", "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 14435},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [
                    {"uuid": "11111111111141118111111111111111", "password": "p1"},
                    {"uuid": "{22222222-2222-4222-8222-222222222222}", "password": "p2"},
                    {"uuid": "urn:uuid:33333333-3333-4333-8333-333333333333", "password": "p3"}
                ]}
            }],
            "outbound": [{
                "tag": "o", "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 14435},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"uuid": "urn:uuid:11111111111141118111111111111111", "password": "p1"}
            }],
            "route": {"final": "o"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).expect("parse alternative TUIC UUIDs");
        let InboundProtocolPlan::Tuic(in0) = plan.inbounds()[0].protocol() else { panic!() };
        assert_eq!(in0.users().len(), 3);
        assert_eq!(in0.users()[0].uuid(), decode_uuid(UUID1).unwrap());
        assert_eq!(in0.users()[1].uuid(), decode_uuid(UUID2).unwrap());
        let OutboundProtocolPlan::Tuic(out0) = plan.outbounds()[0].protocol() else { panic!() };
        assert_eq!(out0.uuid(), decode_uuid(UUID1).unwrap());
        assert!(
            plan.warnings()
                .iter()
                .filter(|w| w.message.contains("canonical lowercase RFC 9562 UUIDv4"))
                .count()
                >= 4
        );
    }

    #[test]
    fn tuic_rejects_pq_only_groups_with_explicit_min_version_12() {
        let (cert_pem, key_pem) = test_cert_key_pems();
        let inbound_bad = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "t", "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 14435},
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
        assert!(err.to_string().contains("PQ-only"), "err={err}");

        let outbound_bad = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 14435},
                "security": {
                    "type": "tls",
                    "settings": {
                        "insecure": true,
                        "minVersion": "1.2",
                        "keyExchangeGroups": ["X25519MLKEM768"]
                    }
                },
                "settings": {"uuid": UUID1}
            }],
            "route": {"final": "o"}
        });
        let err = parse_native_config_json(&outbound_bad.to_string()).unwrap_err();
        assert!(err.to_string().contains("PQ-only"), "err={err}");
    }

    #[test]
    fn tuic_empty_alpn_warns_browser_deviation_and_enforces_quic_ech_outer_alpn() {
        let cfg_chrome = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 14435},
                "security": {
                    "type": "tls",
                    "settings": {
                        "insecure": true,
                        "fingerprint": "chrome",
                        "alpn": []
                    }
                },
                "settings": {"uuid": UUID1}
            }],
            "route": {"final": "o"}
        });
        let plan = parse_native_config_json(&cfg_chrome.to_string()).expect("chrome + empty alpn parses with warning");
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.message.contains("deviates from authentic browser ALPN")),
            "expected browser ALPN deviation warning, got: {:?}",
            plan.warnings()
        );

        let ech_missing_outer = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "tuic",
                "server": {"address": "example.com", "port": 14435},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": [],
                        "ech": {"enabled": true}
                    }
                },
                "settings": {"uuid": UUID1}
            }],
            "route": {"final": "o"}
        });
        let err = parse_native_config_json(&ech_missing_outer.to_string()).unwrap_err();
        assert!(err.to_string().contains("ech.outerAlpn"), "err={err}");

        let ech_explicit_outer = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "tuic",
                "server": {"address": "example.com", "port": 14435},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": [],
                        "ech": {"enabled": true, "outerAlpn": ["h3"]}
                    }
                },
                "settings": {"uuid": UUID1}
            }],
            "route": {"final": "o"}
        });
        parse_native_config_json(&ech_explicit_outer.to_string())
            .expect("TUIC empty inner alpn with explicit non-empty ech.outerAlpn must pass");
    }
}
