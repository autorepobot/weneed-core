#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native JSON `protocol: "shadowsocks"` parser & plan types.
//!
//! Covers:
//! - Canonical 8 ciphers (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305`, `aes-128-gcm`, `aes-256-gcm`,
//!   `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, `none`)
//! - Strict rejection of stream ciphers, `aes-192-gcm`, `chacha20-poly1305` short alias,
//!   `OTA`, `plugin`/`pluginOpts`, and raw-ASCII fallback for SS-2022 PSKs
//! - Disjoint 4 inbound modes (Single-User, SS-2022 AES Multi-User, Legacy AEAD Multi-User
//!   gated by explicit `allowLegacyMultiUser: true`, and SIP023 EIH Relay `destinations[]`)
//! - Outbound `tcpRelay`/`udpRelay`, bare `native` vs non-bare auto `sing-UoTv2`,
//!   colon-separated `iPSK1:...:uPSK` chains for SS-2022 AES, and `sing-mux` (`muxCool` rejected)

use std::collections::{HashMap, HashSet};
use std::fmt;

use weneed_routing_core::{DnsResolverId, Host};
use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::rules::{host, port};
use super::security::Role;
use super::{
    invalid, missing, optional_bool, optional_string, required_string, take_array, take_object,
};
use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::shadowsocks_kdf::{
    blake3_eih_id, decode_ss2022_psk, evp_bytes_to_key, parse_ss2022_psk_chain,
    shadowsocks_account_id,
};
use crate::{
    AddressPlan, ConfigError, ConfigWarning, DirectDialSources, NativeAccountControl,
    NativeInboundMultiplexPlan, NativeMultiplexProtocol, NativeOutboundMultiplexPlan,
    StreamNetwork, StreamPlan, StreamSecurityPlan, TunHostPlatform, VlessFlow,
};

const DEFAULT_SS2022_MAX_REPLAYS: u32 = 65_536;
const MAX_SS2022_MAX_REPLAYS: u32 = 1_048_576;
const LEGACY_MULTIUSER_DOS_WARNING_THRESHOLD: usize = 64;

/// Canonical SIP004 / SS-2022 cipher method allowed for `protocol: "shadowsocks"`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ShadowsocksMethod {
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    XChaCha20IetfPoly1305,
    None,
}

impl ShadowsocksMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ss2022Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Ss2022Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Ss2022ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::XChaCha20IetfPoly1305 => "xchacha20-ietf-poly1305",
            Self::None => "none",
        }
    }

    #[must_use]
    pub const fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    #[must_use]
    pub const fn is_2022_aes(self) -> bool {
        matches!(self, Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm)
    }

    #[must_use]
    pub const fn is_legacy_aead(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm
                | Self::Aes256Gcm
                | Self::ChaCha20IetfPoly1305
                | Self::XChaCha20IetfPoly1305
        )
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Ss2022Aes128Gcm | Self::Aes128Gcm => 16,
            Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305
            | Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::XChaCha20IetfPoly1305 => 32,
            Self::None => 0,
        }
    }

    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }
}

/// Outbound UDP encapsulation mode for Shadowsocks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum ShadowsocksUdpEncoding {
    #[default]
    Native,
    SingUotV2,
    SingUotV1,
}

impl ShadowsocksUdpEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::SingUotV2 => "sing-UoTv2",
            Self::SingUotV1 => "sing-UoTv1",
        }
    }
}

/// Replay protection limits for SS-2022 non-relay inbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShadowsocksReplayLimits {
    pub max_replays: u32,
}

impl Default for ShadowsocksReplayLimits {
    fn default() -> Self {
        Self {
            max_replays: DEFAULT_SS2022_MAX_REPLAYS,
        }
    }
}

/// Validated Shadowsocks inbound user (`Ss2022MultiUser` or `LegacyMultiUser`).
#[derive(Clone, Eq, PartialEq)]
pub struct NativeShadowsocksInboundUser {
    name: Box<str>,
    account_id: Box<str>,
    master_key: Zeroizing<Vec<u8>>,
    raw_password: Zeroizing<Box<str>>,
    eih_id: Option<[u8; 16]>,
    control: NativeAccountControl,
}

impl NativeShadowsocksInboundUser {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub fn master_key(&self) -> &[u8] {
        &self.master_key
    }

    #[must_use]
    pub fn raw_password(&self) -> &str {
        &self.raw_password
    }

    #[must_use]
    pub const fn eih_id(&self) -> Option<[u8; 16]> {
        self.eih_id
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeShadowsocksInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeShadowsocksInboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("master_key", &"[REDACTED]")
            .field("eih_id", &self.eih_id.as_ref().map(|_| "[REDACTED]"))
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validated SIP023 EIH relay destination on `Ss2022Relay` inbound.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeShadowsocksRelayDestination {
    name: Box<str>,
    account_id: Box<str>,
    next_psk: Zeroizing<Vec<u8>>,
    eih_id: [u8; 16],
    address: AddressPlan,
    port: u16,
    control: NativeAccountControl,
}

impl NativeShadowsocksRelayDestination {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub fn next_psk(&self) -> &[u8] {
        &self.next_psk
    }

    #[must_use]
    pub const fn eih_id(&self) -> &[u8; 16] {
        &self.eih_id
    }

    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeShadowsocksRelayDestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeShadowsocksRelayDestination")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("next_psk", &"[REDACTED]")
            .field("eih_id", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Four disjoint Shadowsocks inbound operating modes.
#[derive(Clone, Eq, PartialEq)]
pub enum NativeShadowsocksInboundMode {
    SingleUser {
        master_key: Zeroizing<Vec<u8>>,
        account_id: Box<str>,
    },
    Ss2022MultiUser {
        server_psk: Zeroizing<Vec<u8>>,
        users: Vec<NativeShadowsocksInboundUser>,
    },
    LegacyMultiUser {
        users: Vec<NativeShadowsocksInboundUser>,
    },
    Ss2022Relay {
        server_psk: Zeroizing<Vec<u8>>,
        destinations: Vec<NativeShadowsocksRelayDestination>,
    },
}

impl fmt::Debug for NativeShadowsocksInboundMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SingleUser { account_id, .. } => formatter
                .debug_struct("SingleUser")
                .field("account_id", account_id)
                .field("master_key", &"[REDACTED]")
                .finish(),
            Self::Ss2022MultiUser { users, .. } => formatter
                .debug_struct("Ss2022MultiUser")
                .field("server_psk", &"[REDACTED]")
                .field("users", users)
                .finish(),
            Self::LegacyMultiUser { users } => formatter
                .debug_struct("LegacyMultiUser")
                .field("users", users)
                .finish(),
            Self::Ss2022Relay { destinations, .. } => formatter
                .debug_struct("Ss2022Relay")
                .field("server_psk", &"[REDACTED]")
                .field("destinations", destinations)
                .finish(),
        }
    }
}

/// Validated `protocol: "shadowsocks"` inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeShadowsocksInboundPlan {
    method: ShadowsocksMethod,
    mode: NativeShadowsocksInboundMode,
    udp_relay: bool,
    udp_nat: super::tun::NativeTunUdpNatPlan,
    owns_tcp: bool,
    limits: Option<ShadowsocksReplayLimits>,
    multiplex: Option<NativeInboundMultiplexPlan>,
    unix_listen: Option<(Box<str>, Option<u32>)>,
}

impl NativeShadowsocksInboundPlan {
    #[must_use]
    pub const fn method(&self) -> ShadowsocksMethod {
        self.method
    }

    #[must_use]
    pub const fn mode(&self) -> &NativeShadowsocksInboundMode {
        &self.mode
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
    pub const fn owns_tcp(&self) -> bool {
        self.owns_tcp
    }

    #[must_use]
    pub const fn limits(&self) -> Option<ShadowsocksReplayLimits> {
        self.limits
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeInboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub fn unix_listen(&self) -> Option<(&str, Option<u32>)> {
        self.unix_listen
            .as_ref()
            .map(|(path, mode)| (&**path, *mode))
    }

    #[must_use]
    pub const fn is_relay(&self) -> bool {
        matches!(self.mode, NativeShadowsocksInboundMode::Ss2022Relay { .. })
    }

    #[must_use]
    pub const fn supports_live_user_api(&self) -> bool {
        matches!(
            self.mode,
            NativeShadowsocksInboundMode::Ss2022MultiUser { .. }
                | NativeShadowsocksInboundMode::LegacyMultiUser { .. }
        )
    }

    /// Bare carrier invariant: bare network TCP (no header) + `security: "none"`
    /// opens native TCP + native UDP when `udpRelay` is enabled. Non-bare carriers (WS/TLS/
    /// REALITY/gRPC/XHTTP/QUIC/mKCP/Unix) never open implicit raw UDP sockets.
    #[must_use]
    pub fn is_bare_network_carrier(&self, stream: &StreamPlan) -> bool {
        self.unix_listen.is_none()
            && stream.network() == StreamNetwork::Tcp
            && stream.tcp_header().is_none()
            && matches!(stream.security(), StreamSecurityPlan::None)
    }

    pub(crate) fn with_unix_listen(mut self, unix_listen: Option<(Box<str>, Option<u32>)>) -> Self {
        self.unix_listen = unix_listen;
        self
    }

    pub(crate) const fn with_owns_tcp(mut self, owns_tcp: bool) -> Self {
        self.owns_tcp = owns_tcp;
        self
    }
}

/// Server endpoint of a native Shadowsocks outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShadowsocksServerEndpoint {
    Tcp { address: AddressPlan, port: u16 },
    Unix { path: Box<str> },
}

/// Validated `protocol: "shadowsocks"` outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeShadowsocksOutboundPlan {
    endpoint: ShadowsocksServerEndpoint,
    discovery: Option<crate::ServerDiscoveryPlan>,
    method: ShadowsocksMethod,
    psk_chain: Vec<Zeroizing<Vec<u8>>>,
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: ShadowsocksUdpEncoding,
    udp_association_mode: super::tun::UdpAssociationMode,
    multiplex: Option<NativeOutboundMultiplexPlan>,
    physical_resolver: Option<DnsResolverId>,
    physical_sources: DirectDialSources,
}

impl fmt::Debug for NativeShadowsocksOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeShadowsocksOutboundPlan")
            .field("endpoint", &self.endpoint)
            .field("method", &self.method)
            .field("psk_chain_len", &self.psk_chain.len())
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_encoding", &self.udp_encoding)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("multiplex", &self.multiplex)
            .finish_non_exhaustive()
    }
}

impl NativeShadowsocksOutboundPlan {
    #[must_use]
    pub const fn endpoint(&self) -> &ShadowsocksServerEndpoint {
        &self.endpoint
    }

    #[must_use]
    pub fn tcp_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        match &self.endpoint {
            ShadowsocksServerEndpoint::Tcp { address, port } => Some((address, *port)),
            ShadowsocksServerEndpoint::Unix { .. } => None,
        }
    }

    #[must_use]
    pub const fn method(&self) -> ShadowsocksMethod {
        self.method
    }

    #[must_use]
    pub fn psk_chain(&self) -> &[Zeroizing<Vec<u8>>] {
        &self.psk_chain
    }

    #[must_use]
    pub fn final_key(&self) -> &[u8] {
        self.psk_chain
            .last()
            .map_or(&[], |k| k.as_slice())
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
    pub const fn udp_encoding(&self) -> ShadowsocksUdpEncoding {
        self.udp_encoding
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
    pub const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    #[must_use]
    pub const fn physical_sources(&self) -> DirectDialSources {
        self.physical_sources
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.discovery.as_ref()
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

/// Dynamic user creation input for live Shadowsocks API additions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowsocksLiveUserInput<'a> {
    pub password: &'a str,
    pub name: &'a str,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated Shadowsocks inbound account ready for live API insertion.
#[derive(Clone, Eq, PartialEq)]
pub struct ShadowsocksLiveUserValidated {
    pub master_key: Zeroizing<Vec<u8>>,
    pub raw_password: Zeroizing<Box<str>>,
    pub eih_id: Option<[u8; 16]>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

impl fmt::Debug for ShadowsocksLiveUserValidated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowsocksLiveUserValidated")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("master_key", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validated Shadowsocks live password tuple `(master_key, eih_id, account_id)`.
pub type ShadowsocksLivePasswordValidated = (Zeroizing<Vec<u8>>, Option<[u8; 16]>, Box<str>);

type DerivedShadowsocksUserKey = (Zeroizing<Vec<u8>>, Option<[u8; 16]>);

/// Validates a replacement password when patching a live Shadowsocks multi-user account.
///
/// # Errors
/// Returns a sanitized validation message on empty/invalid PSK or collision.
pub fn validate_shadowsocks_live_password(
    method: ShadowsocksMethod,
    raw_password: &str,
    self_key: Option<&[u8]>,
    existing_keys: &[Vec<u8>],
) -> Result<ShadowsocksLivePasswordValidated, String> {
    let (key, eih) = derive_inbound_user_key(method, raw_password)?;
    let collides = existing_keys
        .iter()
        .any(|other| other.as_slice() == key.as_slice() && self_key != Some(other.as_slice()));
    if collides {
        return Err("duplicate Shadowsocks key material in inbound".to_owned());
    }
    let account_id = shadowsocks_account_id(&key);
    Ok((key, eih, account_id))
}

/// Validates one dynamically added Shadowsocks user (`Ss2022MultiUser` or `LegacyMultiUser`).
///
/// # Errors
/// Returns a sanitized validation error string if invalid, duplicate, or unsupported on the mode.
pub fn validate_shadowsocks_live_user(
    method: ShadowsocksMethod,
    is_multi_user: bool,
    input: &ShadowsocksLiveUserInput<'_>,
    existing_keys: &[Vec<u8>],
) -> Result<ShadowsocksLiveUserValidated, String> {
    if !is_multi_user {
        return Err("Shadowsocks live user API requires multi-user mode (SS-2022 AES serverPassword+users[] or legacy AEAD allowLegacyMultiUser: true)".to_owned());
    }
    let (master_key, eih_id, account_id) =
        validate_shadowsocks_live_password(method, input.password, None, existing_keys)?;
    if let (Some(nb), Some(exp)) = (input.not_before_unix_ms, input.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("expiresAt must be strictly greater than notBefore".to_owned());
    }
    Ok(ShadowsocksLiveUserValidated {
        master_key,
        raw_password: Zeroizing::new(input.password.into()),
        eih_id,
        account_id,
        name: input.name.into(),
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.filter(|s| !s.is_empty()).map(Into::into),
        },
    })
}

fn derive_inbound_user_key(
    method: ShadowsocksMethod,
    raw_password: &str,
) -> Result<DerivedShadowsocksUserKey, String> {
    if method.is_2022_aes() {
        if raw_password.contains(':') {
            return Err("SS-2022 inbound user password cannot contain ':'".to_owned());
        }
        let psk = decode_ss2022_psk(raw_password, method.key_len()).map_err(str::to_owned)?;
        let eih = blake3_eih_id(&psk);
        Ok((psk, Some(eih)))
    } else if method.is_legacy_aead() {
        if raw_password.is_empty() || raw_password.bytes().all(|b| b.is_ascii_whitespace()) {
            return Err("Shadowsocks AEAD password must not be empty or all ASCII whitespace".to_owned());
        }
        let key = evp_bytes_to_key(raw_password.as_bytes(), method.key_len());
        Ok((key, None))
    } else {
        Err(format!("Shadowsocks method \"{}\" does not support multi-user accounts", method.as_str()))
    }
}

fn parse_method(object: &mut JsonObject) -> Result<ShadowsocksMethod, ConfigError> {
    let path = object.field_path("method");
    let raw = required_string(object, "method")?;
    match raw.as_str() {
        "2022-blake3-aes-128-gcm" => Ok(ShadowsocksMethod::Ss2022Aes128Gcm),
        "2022-blake3-aes-256-gcm" => Ok(ShadowsocksMethod::Ss2022Aes256Gcm),
        "2022-blake3-chacha20-poly1305" => Ok(ShadowsocksMethod::Ss2022ChaCha20Poly1305),
        "aes-128-gcm" => Ok(ShadowsocksMethod::Aes128Gcm),
        "aes-256-gcm" => Ok(ShadowsocksMethod::Aes256Gcm),
        "chacha20-ietf-poly1305" => Ok(ShadowsocksMethod::ChaCha20IetfPoly1305),
        "xchacha20-ietf-poly1305" => Ok(ShadowsocksMethod::XChaCha20IetfPoly1305),
        "none" => Ok(ShadowsocksMethod::None),
        "chacha20-poly1305" => Err(invalid(
            &path,
            "use canonical SIP004 name \"chacha20-ietf-poly1305\" for Shadowsocks (\"chacha20-poly1305\" is rejected)",
        )),
        "xchacha20-poly1305" => Err(invalid(
            &path,
            "use canonical name \"xchacha20-ietf-poly1305\" for Shadowsocks",
        )),
        "2022-blake3-chacha20-ietf-poly1305" => Err(invalid(
            &path,
            "use canonical SS-2022 name \"2022-blake3-chacha20-poly1305\"",
        )),
        _ => Err(invalid(
            &path,
            "unsupported or insecure Shadowsocks method; supported methods are \"2022-blake3-aes-128-gcm\", \"2022-blake3-aes-256-gcm\", \"2022-blake3-chacha20-poly1305\", \"aes-128-gcm\", \"aes-256-gcm\", \"chacha20-ietf-poly1305\", \"xchacha20-ietf-poly1305\", and \"none\"",
        )),
    }
}

fn reject_forbidden_common_fields(object: &JsonObject) -> Result<(), ConfigError> {
    for (field, msg) in [
        ("tls", "shadowsocks does not use settings.tls; configure top-level inbound/outbound security"),
        ("ota", "obsolete Shadowsocks OTA is rejected"),
        ("plugin", "external SIP003 plugins are unsupported; configure native transport and security"),
        ("pluginOpts", "external SIP003 pluginOpts are unsupported"),
        ("passwordHash", "shadowsocks does not accept raw passwordHash"),
        ("flow", "shadowsocks does not support flow"),
        ("packetEncoding", "shadowsocks uses udpEncoding instead of packetEncoding"),
    ] {
        if object.get_exact(field).is_some() {
            return Err(invalid(object.field_path(field), msg));
        }
    }
    Ok(())
}

fn parse_ss_limits(
    settings: &mut JsonObject,
    method: ShadowsocksMethod,
    is_relay: bool,
) -> Result<Option<ShadowsocksReplayLimits>, ConfigError> {
    let limits_path = settings.field_path("limits");
    let Some(mut obj) = take_object(settings, "limits")? else {
        return Ok(None);
    };
    if !method.is_2022() || is_relay {
        return Err(invalid(
            &limits_path,
            "settings.limits is only valid on SS-2022 non-relay inbounds (forbidden on legacy AEAD, \"none\", and destinations relay)",
        ));
    }
    let max_replays_path = obj.field_path("maxReplays");
    let max_replays = match obj.take_exact("maxReplays") {
        None => DEFAULT_SS2022_MAX_REPLAYS,
        Some(value) => {
            let n = super::integer(&max_replays_path, &value)?;
            if n == 0 || n > u64::from(MAX_SS2022_MAX_REPLAYS) {
                return Err(invalid(
                    &max_replays_path,
                    "limits.maxReplays must be an integer in 1..=1048576",
                ));
            }
            u32::try_from(n).map_err(|_| {
                invalid(
                    &max_replays_path,
                    "limits.maxReplays must be an integer in 1..=1048576",
                )
            })?
        }
    };
    obj.finish()?;
    Ok(Some(ShadowsocksReplayLimits { max_replays }))
}

#[allow(
    clippy::too_many_lines,
    reason = "native Shadowsocks inbound parser validates SS-2022/legacy/relay modes, users, transport, and security in one pass"
)]
pub(super) fn parse_inbound(
    object: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<(NativeShadowsocksInboundPlan, StreamPlan), ConfigError> {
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
    if let Some(secs) = object
        .get_exact("security")
        .and_then(|v| v.as_object())
        .and_then(|sec| {
            let effective_none = match sec.get("type") {
                None => true,
                Some(value) => value.as_str() == Some("none"),
            };
            effective_none
                .then(|| sec.get("handshakeTimeoutSecs"))
                .flatten()
        })
    {
        let _ = secs;
        return Err(invalid(
            object.field_path("security.handshakeTimeoutSecs"),
            "handshakeTimeoutSecs is forbidden when security.type is \"none\"",
        ));
    }
    if object
        .get_exact("security")
        .and_then(|v| v.as_object())
        .is_some_and(|sec| {
            let effective_none = match sec.get("type") {
                None => true,
                Some(value) => value.as_str() == Some("none"),
            };
            effective_none && sec.get("settings").is_some()
        })
    {
        return Err(invalid(
            object.field_path("security.settings"),
            "security.settings is forbidden when security.type is \"none\"",
        ));
    }

    let stream = super::transport::parse(
        object,
        Role::Server,
        certificates,
        limits,
        general_quic,
        None,
        warnings,
    )?;
    let mpx_field_path = object.field_path("multiplex");
    let has_multiplex_field = object.get_exact("multiplex").is_some();
    let (multiplex, _mpx_enabled_path) =
        super::vless::parse_inbound_multiplex(object, tun_platform, warnings)?;

    let mut settings = take_object(object, "settings")?;
    if settings.is_none() {
        return Err(missing(object, "settings"));
    }
    let Some(mut settings) = settings.take() else {
        unreachable!()
    };
    reject_forbidden_common_fields(&settings)?;

    let method_path = settings.field_path("method");
    let method = parse_method(&mut settings)?;
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);

    let pw_path = settings.field_path("password");
    let spw_path = settings.field_path("serverPassword");
    let users_path = settings.field_path("users");
    let dests_path = settings.field_path("destinations");
    let allow_legacy_path = settings.field_path("allowLegacyMultiUser");

    let has_password = settings.get_exact("password").is_some();
    let has_server_password = settings.get_exact("serverPassword").is_some();
    let has_users = settings.get_exact("users").is_some();
    let has_destinations = settings.get_exact("destinations").is_some();
    let allow_legacy_multi = optional_bool(&mut settings, "allowLegacyMultiUser")?;

    let is_relay = has_destinations;
    if is_relay && has_multiplex_field {
        return Err(invalid(
            &mpx_field_path,
            "SIP023 EIH relay mode (settings.destinations) forbids multiplex",
        ));
    }
    let udp_nat = if is_relay {
        if settings.get_exact("udpNat").is_some() {
            return Err(invalid(
                settings.field_path("udpNat"),
                "SIP023 EIH relay mode (settings.destinations) forbids settings.udpNat",
            ));
        }
        super::tun::NativeTunUdpNatPlan::default()
    } else {
        super::tun::parse_inbound_udp_nat(
            &mut settings,
            udp_relay,
            "shadowsocks settings.udpNat is ignored when udpRelay is false",
            default_udp_nat,
            warnings,
        )?
    };
    let replay_limits = parse_ss_limits(&mut settings, method, is_relay)?;

    if matches!(method, ShadowsocksMethod::Ss2022ChaCha20Poly1305)
        && (has_server_password || has_users || has_destinations || allow_legacy_multi.is_some())
    {
        return Err(invalid(
            &method_path,
            "\"2022-blake3-chacha20-poly1305\" only supports single-user mode (serverPassword, users, and destinations are AES-2022 only)",
        ));
    }
    if matches!(method, ShadowsocksMethod::None)
        && (has_server_password || has_users || has_destinations || allow_legacy_multi.is_some())
    {
        return Err(invalid(
            &method_path,
            "method \"none\" only supports single-user mode",
        ));
    }

    let mode = if has_password {
        if has_server_password {
            return Err(invalid(
                &spw_path,
                "settings.password and settings.serverPassword are mutually exclusive",
            ));
        }
        if has_users {
            return Err(invalid(
                &users_path,
                "settings.password and settings.users are mutually exclusive",
            ));
        }
        if has_destinations {
            return Err(invalid(
                &dests_path,
                "settings.password and settings.destinations are mutually exclusive",
            ));
        }
        if allow_legacy_multi.is_some() {
            return Err(invalid(
                &allow_legacy_path,
                "allowLegacyMultiUser is only valid on legacy AEAD multi-user mode",
            ));
        }
        let raw_pw = required_string(&mut settings, "password")?;
        if method == ShadowsocksMethod::None {
            if !raw_pw.is_empty() {
                warnings.push(ConfigWarning {
                    path: pw_path,
                    message: "method \"none\" ignores password and leaves Shadowsocks payloads unencrypted".into(),
                });
            }
            NativeShadowsocksInboundMode::SingleUser {
                master_key: Zeroizing::new(Vec::new()),
                account_id: shadowsocks_account_id(&[]),
            }
        } else if method.is_2022() {
            let psk = decode_ss2022_psk(&raw_pw, method.key_len())
                .map_err(|msg| invalid(&pw_path, msg))?;
            let account_id = shadowsocks_account_id(&psk);
            NativeShadowsocksInboundMode::SingleUser {
                master_key: psk,
                account_id,
            }
        } else {
            if raw_pw.is_empty() || raw_pw.bytes().all(|b| b.is_ascii_whitespace()) {
                return Err(invalid(
                    &pw_path,
                    "Shadowsocks AEAD password must not be empty or all ASCII whitespace",
                ));
            }
            let key = evp_bytes_to_key(raw_pw.as_bytes(), method.key_len());
            let account_id = shadowsocks_account_id(&key);
            NativeShadowsocksInboundMode::SingleUser {
                master_key: key,
                account_id,
            }
        }
    } else if has_destinations {
        if !method.is_2022_aes() {
            return Err(invalid(
                &dests_path,
                "SIP023 EIH relay destinations require SS-2022 AES method (2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm)",
            ));
        }
        if has_users {
            return Err(invalid(
                &users_path,
                "settings.users and settings.destinations are mutually exclusive",
            ));
        }
        if allow_legacy_multi.is_some() {
            return Err(invalid(
                &allow_legacy_path,
                "allowLegacyMultiUser is invalid in SS-2022 relay mode",
            ));
        }
        let raw_spw = optional_string(&mut settings, "serverPassword")?
            .ok_or_else(|| missing(&settings, "serverPassword"))?;
        let server_psk = decode_ss2022_psk(&raw_spw, method.key_len())
            .map_err(|msg| invalid(&spw_path, msg))?;
        let raw_dests = take_array(&mut settings, "destinations")?;
        if raw_dests.is_empty() {
            return Err(invalid(
                &dests_path,
                "settings.destinations must contain at least one relay destination",
            ));
        }
        let mut seen_eih = HashSet::new();
        let mut destinations = Vec::with_capacity(raw_dests.len());
        for (idx, item) in raw_dests.into_iter().enumerate() {
            let item_path = format!("{dests_path}[{idx}]");
            let mut obj = JsonObject::from_value(item, item_path)?;
            let name = optional_string(&mut obj, "name")?.unwrap_or_default();
            let dpw_path = obj.field_path("password");
            let dpw = required_string(&mut obj, "password")?;
            let next_psk = decode_ss2022_psk(&dpw, method.key_len())
                .map_err(|msg| invalid(&dpw_path, msg))?;
            let eih_id = blake3_eih_id(&next_psk);
            if !seen_eih.insert(eih_id) {
                return Err(invalid(
                    &dpw_path,
                    "duplicate SIP023 EIH key identity BLAKE3(password)[..16] in relay destinations",
                ));
            }
            let addr_path = obj.field_path("address");
            let addr_str = required_string(&mut obj, "address")?;
            let address = match host(&addr_str, &addr_path)? {
                Host::Ip(ip) => AddressPlan::Ip(ip.to_canonical()),
                Host::Domain(domain) => AddressPlan::Domain(domain.as_str().to_owned()),
            };
            let port_path = obj.field_path("port");
            let port_val = obj
                .take_exact("port")
                .ok_or_else(|| missing(&obj, "port"))?;
            let port = port(&port_val, &port_path)?;
            let control = super::connection_policy::parse_account_control(
                &mut obj,
                policy_refs,
                startup_now_ms,
                warnings,
            )?;
            obj.finish()?;
            destinations.push(NativeShadowsocksRelayDestination {
                name: name.into_boxed_str(),
                account_id: shadowsocks_account_id(&next_psk),
                next_psk,
                eih_id,
                address,
                port,
                control,
            });
        }
        NativeShadowsocksInboundMode::Ss2022Relay {
            server_psk,
            destinations,
        }
    } else if has_server_password || has_users {
        if method.is_2022_aes() {
            if allow_legacy_multi.is_some() {
                return Err(invalid(
                    &allow_legacy_path,
                    "allowLegacyMultiUser is invalid in SS-2022 mode",
                ));
            }
            let raw_spw = optional_string(&mut settings, "serverPassword")?
                .ok_or_else(|| missing(&settings, "serverPassword"))?;
            let server_psk = decode_ss2022_psk(&raw_spw, method.key_len())
                .map_err(|msg| invalid(&spw_path, msg))?;
            if !has_users {
                return Err(missing(&settings, "users"));
            }
            let raw_users = take_array(&mut settings, "users")?;
            if raw_users.is_empty() {
                warnings.push(ConfigWarning {
                    path: users_path.clone(),
                    message: "SS-2022 multi-user inbound starts with empty users[]; add accounts dynamically via general.api".into(),
                });
            }
            let mut seen_keys: HashMap<Vec<u8>, usize> = HashMap::new();
            let mut users = Vec::with_capacity(raw_users.len());
            for (idx, item) in raw_users.into_iter().enumerate() {
                let item_path = format!("{users_path}[{idx}]");
                let mut uobj = JsonObject::from_value(item, item_path)?;
                let name = optional_string(&mut uobj, "name")?.unwrap_or_default();
                let upw_path = uobj.field_path("password");
                let upw = required_string(&mut uobj, "password")?;
                let upsk = decode_ss2022_psk(&upw, method.key_len())
                    .map_err(|msg| invalid(&upw_path, msg))?;
                if seen_keys.insert(upsk.to_vec(), idx).is_some() {
                    return Err(invalid(
                        &upw_path,
                        "duplicate SS-2022 uPSK / EIH identity in inbound users",
                    ));
                }
                let eih_id = blake3_eih_id(&upsk);
                let account_id = shadowsocks_account_id(&upsk);
                let control = super::connection_policy::parse_account_control(
                    &mut uobj,
                    policy_refs,
                    startup_now_ms,
                    warnings,
                )?;
                uobj.finish()?;
                users.push(NativeShadowsocksInboundUser {
                    name: name.into_boxed_str(),
                    account_id,
                    master_key: upsk,
                    raw_password: Zeroizing::new(upw.into_boxed_str()),
                    eih_id: Some(eih_id),
                    control,
                });
            }
            NativeShadowsocksInboundMode::Ss2022MultiUser { server_psk, users }
        } else {
            if has_server_password {
                return Err(invalid(
                    &spw_path,
                    "settings.serverPassword is only supported on SS-2022 AES ciphers",
                ));
            }
            if allow_legacy_multi != Some(true) {
                return Err(invalid(
                    &allow_legacy_path,
                    "legacy AEAD multi-user requires explicit \"allowLegacyMultiUser\": true (O(N) trial decryption cost); or use SS-2022 AES for O(1) EIH lookup",
                ));
            }
            let raw_users = take_array(&mut settings, "users")?;
            if raw_users.is_empty() {
                warnings.push(ConfigWarning {
                    path: users_path.clone(),
                    message: "legacy AEAD multi-user inbound has empty users[] and awaits live API additions".into(),
                });
            } else {
                warnings.push(ConfigWarning {
                    path: users_path.clone(),
                    message: "legacy AEAD multi-user inbound performs O(N) per-connection trial decryption (UDP cached per srcIp:srcPort); consider upgrading to SS-2022 AES for O(1) EIH".into(),
                });
            }
            let mut seen_keys: HashMap<Vec<u8>, usize> = HashMap::new();
            let mut users = Vec::with_capacity(raw_users.len());
            let mut active_count = 0usize;
            for (idx, item) in raw_users.into_iter().enumerate() {
                let item_path = format!("{users_path}[{idx}]");
                let mut uobj = JsonObject::from_value(item, item_path)?;
                let name = optional_string(&mut uobj, "name")?.unwrap_or_default();
                let upw_path = uobj.field_path("password");
                let upw = required_string(&mut uobj, "password")?;
                if upw.is_empty() || upw.bytes().all(|b| b.is_ascii_whitespace()) {
                    return Err(invalid(
                        &upw_path,
                        "Shadowsocks AEAD password must not be empty or all ASCII whitespace",
                    ));
                }
                let master_key = evp_bytes_to_key(upw.as_bytes(), method.key_len());
                if seen_keys.insert(master_key.to_vec(), idx).is_some() {
                    return Err(invalid(
                        &upw_path,
                        "duplicate legacy Shadowsocks master key in inbound users",
                    ));
                }
                let control = super::connection_policy::parse_account_control(
                    &mut uobj,
                    policy_refs,
                    startup_now_ms,
                    warnings,
                )?;
                if control.enabled {
                    active_count += 1;
                }
                let account_id = shadowsocks_account_id(&master_key);
                uobj.finish()?;
                users.push(NativeShadowsocksInboundUser {
                    name: name.into_boxed_str(),
                    account_id,
                    master_key,
                    raw_password: Zeroizing::new(upw.into_boxed_str()),
                    eih_id: None,
                    control,
                });
            }
            if active_count > LEGACY_MULTIUSER_DOS_WARNING_THRESHOLD {
                warnings.push(ConfigWarning {
                    path: users_path,
                    message: format!(
                        "high severity: legacy AEAD multi-user inbound has {active_count} active users (> {LEGACY_MULTIUSER_DOS_WARNING_THRESHOLD}), amplifying unauthenticated CPU trial-decryption DoS surface; migrate to 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm"
                    )
                    .into(),
                });
            }
            NativeShadowsocksInboundMode::LegacyMultiUser { users }
        }
    } else if method == ShadowsocksMethod::None {
        if allow_legacy_multi.is_some() {
            return Err(invalid(
                &allow_legacy_path,
                "allowLegacyMultiUser is invalid when method is \"none\"",
            ));
        }
        NativeShadowsocksInboundMode::SingleUser {
            master_key: Zeroizing::new(Vec::new()),
            account_id: shadowsocks_account_id(&[]),
        }
    } else {
        return Err(missing(&settings, "password"));
    };

    settings.finish()?;
    Ok((
        NativeShadowsocksInboundPlan {
            method,
            mode,
            udp_relay,
            udp_nat,
            owns_tcp: true,
            limits: replay_limits,
            multiplex,
            unix_listen: None,
        },
        stream,
    ))
}

fn parse_outbound_endpoint(
    object: &mut JsonObject,
    hopping_peek: Option<&super::quic::HoppingPeek>,
    tun_platform: TunHostPlatform,
) -> Result<
    (
        ShadowsocksServerEndpoint,
        Option<crate::ServerDiscoveryPlan>,
        Option<String>,
    ),
    ConfigError,
> {
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        hopping_peek,
        tun_platform,
    )?;
    let (ep, discovery) = match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Unix { path, .. } => {
            (ShadowsocksServerEndpoint::Unix { path }, None)
        }
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => (ShadowsocksServerEndpoint::Tcp { address, port }, discovery),
    };
    Ok((ep, discovery, parsed.address_path))
}

#[allow(
    clippy::too_many_lines,
    reason = "native Shadowsocks outbound parser validates SS-2022/legacy methods, PSK chains, transport, multiplex, and security in one pass"
)]
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    mut dial: super::xhttp_download::Dial<'_>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeShadowsocksOutboundPlan, StreamPlan), ConfigError> {
    if let Some(sec_map) = object.get_exact("security").and_then(|v| v.as_object())
        && match sec_map.get("type") {
            None => true,
            Some(value) => value.as_str() == Some("none"),
        }
    {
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

    let hopping_peek = super::quic::peek_xhttp_hopping(object)?;
    let (endpoint, discovery, tcp_address_path) =
        parse_outbound_endpoint(object, hopping_peek.as_ref(), tun_platform)?;
    dial.parent_unix_path = match &endpoint {
        ShadowsocksServerEndpoint::Unix { path } => Some(path.clone()),
        ShadowsocksServerEndpoint::Tcp { .. } => None,
    };
    dial.parent_discovery.clone_from(&discovery);

    let has_detour = dial.parent_options.detour.is_some();
    let sec_type = object
        .get_exact("security")
        .and_then(|sec| sec.get("type"))
        .and_then(serde_json::Value::as_str);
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
        .and_then(serde_json::Value::as_bool)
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

    let (role_addr, role_port) = match &endpoint {
        ShadowsocksServerEndpoint::Tcp { address, port } => (address.clone(), *port),
        ShadowsocksServerEndpoint::Unix { .. } => (
            AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            0,
        ),
    };
    let stream = super::transport::parse(
        object,
        Role::Client(&role_addr, role_port),
        certificates,
        limits,
        general_quic,
        Some(dial),
        warnings,
    )?;

    let multiplex_obj = take_object(object, "multiplex")?;
    let mut settings = take_object(object, "settings")?
        .ok_or_else(|| missing(object, "settings"))?;
    reject_forbidden_common_fields(&settings)?;
    for inbound_only in ["serverPassword", "users", "destinations", "allowLegacyMultiUser", "limits"] {
        if settings.get_exact(inbound_only).is_some() {
            return Err(invalid(
                settings.field_path(inbound_only),
                "inbound-only Shadowsocks setting is not valid on outbound",
            ));
        }
    }

    let method = parse_method(&mut settings)?;
    let pw_path = settings.field_path("password");
    let psk_chain = if method == ShadowsocksMethod::None {
        if let Some(raw_pw) = optional_string(&mut settings, "password")?
            && !raw_pw.is_empty()
        {
            warnings.push(ConfigWarning {
                path: pw_path,
                message: "method \"none\" ignores password and leaves Shadowsocks payloads unencrypted".into(),
            });
        }
        Vec::new()
    } else if method.is_2022() {
        let raw_pw = required_string(&mut settings, "password")?;
        parse_ss2022_psk_chain(&raw_pw, method.key_len(), method.is_2022_aes())
            .map_err(|msg| invalid(&pw_path, msg))?
    } else {
        let raw_pw = required_string(&mut settings, "password")?;
        if raw_pw.is_empty() || raw_pw.bytes().all(|b| b.is_ascii_whitespace()) {
            return Err(invalid(
                &pw_path,
                "Shadowsocks AEAD password must not be empty or all ASCII whitespace",
            ));
        }
        vec![evp_bytes_to_key(raw_pw.as_bytes(), method.key_len())]
    };

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings.path(),
            "at least one of tcpRelay or udpRelay must be true",
        ));
    }

    let udp_encoding_path = settings.field_path("udpEncoding");
    let explicit_udp_encoding_str = optional_string(&mut settings, "udpEncoding")?;
    if !udp_relay && explicit_udp_encoding_str.is_some() {
        return Err(invalid(
            &udp_encoding_path,
            "udpEncoding is forbidden when udpRelay is false",
        ));
    }
    let explicit_udp_encoding = match explicit_udp_encoding_str.as_deref() {
        None => None,
        Some("native") => Some(ShadowsocksUdpEncoding::Native),
        Some("sing-UoTv2") => Some(ShadowsocksUdpEncoding::SingUotV2),
        Some("sing-UoTv1") => Some(ShadowsocksUdpEncoding::SingUotV1),
        Some(_) => {
            return Err(invalid(
                &udp_encoding_path,
                "supported shadowsocks udpEncoding values are \"native\", \"sing-UoTv2\", and \"sing-UoTv1\"",
            ));
        }
    };

    let is_bare = matches!(endpoint, ShadowsocksServerEndpoint::Tcp { .. })
        && stream.network() == StreamNetwork::Tcp
        && stream.tcp_header().is_none()
        && matches!(stream.security(), StreamSecurityPlan::None);

    let effective_udp_encoding = if is_bare {
        explicit_udp_encoding.unwrap_or(ShadowsocksUdpEncoding::Native)
    } else {
        match explicit_udp_encoding {
            None => ShadowsocksUdpEncoding::SingUotV2,
            Some(ShadowsocksUdpEncoding::Native) => {
                if matches!(endpoint, ShadowsocksServerEndpoint::Unix { .. }) {
                    return Err(invalid(
                        &udp_encoding_path,
                        "shadowsocks outbound with server.unixPath cannot use udpEncoding \"native\"; use \"sing-UoTv2\" or \"sing-UoTv1\"",
                    ));
                }
                if method == ShadowsocksMethod::None {
                    return Err(invalid(
                        &udp_encoding_path,
                        "non-bare shadowsocks outbound with method \"none\" cannot use udpEncoding \"native\" because raw UDP would bypass outer encryption",
                    ));
                }
                warnings.push(ConfigWarning {
                    path: udp_encoding_path.clone(),
                    message: "shadowsocks non-bare outbound uses explicit udpEncoding \"native\": UDP packets are sent directly over AEAD/SS-2022 UDP sockets outside transport/TLS, exposing server IP:UDP topology".into(),
                });
                ShadowsocksUdpEncoding::Native
            }
            Some(uot) => uot,
        }
    };
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;

    settings.finish()?;

    // Re-use multiplex parser, forbid muxCool on Shadowsocks,
    // and ensure non-default explicit udpEncoding warnings align accurately.
    let mpx_path_hint = multiplex_obj.as_ref().map(|m| m.field_path("protocol"));
    let mpx_only_tcp_path = multiplex_obj.as_ref().map(|m| m.field_path("onlyTcp"));
    let mut dummy_xudp = None;
    let non_default_explicit_udp = explicit_udp_encoding.is_some_and(|enc| {
        if is_bare {
            enc != ShadowsocksUdpEncoding::Native
        } else {
            enc != ShadowsocksUdpEncoding::SingUotV2
        }
    });
    let multiplex = super::vless::parse_outbound_multiplex(
        multiplex_obj,
        &super::vless::OutboundMultiplexContext {
            flow: VlessFlow::None,
            is_reverse_bound: false,
            stream: &stream,
            explicit_udp_encoding: non_default_explicit_udp,
            udp_encoding_path: &udp_encoding_path,
            general_limits: limits,
            tun_platform,
        },
        &mut dummy_xudp,
        warnings,
    )?;
    if let Some(mpx) = &multiplex
        && mpx.protocol == NativeMultiplexProtocol::MuxCool
    {
        return Err(invalid(
            mpx_path_hint.unwrap_or_else(|| object.field_path("multiplex.protocol")),
            "shadowsocks outbound does not support muxCool; use \"h2mux\", \"smux\", or \"yamux\"",
        ));
    }
    if !tcp_relay
        && multiplex
            .as_ref()
            .is_some_and(|m| m.enabled && m.only_tcp)
    {
        return Err(invalid(
            mpx_only_tcp_path.unwrap_or_else(|| object.field_path("multiplex.onlyTcp")),
            "shadowsocks pure-UDP outbound (tcpRelay: false) forbids multiplex.enabled: true with onlyTcp: true",
        ));
    }

    if let ShadowsocksServerEndpoint::Tcp { address, .. } = &endpoint
        && super::vless::needs_plaintext_warning(address)
    {
        let warn_path = tcp_address_path.unwrap_or_else(|| object.field_path("server.address"));
        if method == ShadowsocksMethod::None
            && matches!(stream.security(), StreamSecurityPlan::None)
        {
            if !has_detour {
                warnings.push(ConfigWarning {
                    path: warn_path,
                    message: "high severity (L17-01): shadowsocks outbound with method \"none\" and security \"none\" transmits unencrypted cleartext to an external server".into(),
                });
            }
        } else if is_bare {
            warnings.push(ConfigWarning {
                path: warn_path,
                message: "medium severity: bare shadowsocks outbound lacks TLS forward secrecy (PFS) and presents fully random AEAD framing to external networks".into(),
            });
        }
    }

    // Check internal unused dummy_xudp to ensure clippy is happy (it's always None).
    let _ = dummy_xudp;

    Ok((
        NativeShadowsocksOutboundPlan {
            endpoint,
            discovery,
            method,
            psk_chain,
            tcp_relay,
            udp_relay,
            udp_encoding: effective_udp_encoding,
            udp_association_mode,
            multiplex,
            physical_resolver: None,
            physical_sources: DirectDialSources::default(),
        },
        stream,
    ))
}
