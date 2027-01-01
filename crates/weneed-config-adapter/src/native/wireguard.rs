// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `endpoints[type = "wireguard"]` parser & validator.
//!
//! Covers Standard `WireGuard`, Cloudflare WARP (`reserved`), and `AmneziaWG` v1.0-v3.1
//! (`junk`, `paddings`, ranged `headers`, CPS `signaturePackets`, `headerProtectionKey`,
//! `contentPaddingBytes`, `randomTrailers`, `disableCookies`, `timings`, ranged
//! `persistentKeepaliveSecs`), plus WARP x AWG coexistence rules and secret redaction.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use base64ct::{Base64, Encoding};
use serde_json::Value;
use weneed_routing_core::{DnsResolverId, Host, IpPrefix};
use zeroize::Zeroize;

use super::access_control::{self, InboundAccessControl};
#[cfg(test)]
use super::connection_policy::NativeConnectionPolicyPlan;
use super::connection_policy::{
    NativeAccountControl, PolicyReferences, parse_account_control, sha256_bytes,
};
use super::rules::{self, RuleSets};
use super::tun::{self, NativeTunStack, NativeTunUdpNatPlan, TunHostPlatform};
use super::{
    integer, invalid, missing, optional_bool, optional_string, required, required_string,
    take_array, take_object, wrong_type,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

mod dial;
mod endpoints;
mod peer_options;
mod x25519;

pub(super) use dial::DialFieldPresence;
pub use dial::NativeWireguardDialPlan;
#[cfg(test)]
pub use endpoints::StandaloneWireguardEndpointPlan;
#[cfg(test)]
pub(super) use endpoints::parse_wireguard_endpoint_standalone;
pub(super) use endpoints::{
    finalize_endpoints, parse_endpoints_prelim, validate_endpoints_post_groups,
    warn_wireguard_detour_default_mtu,
};
pub use endpoints::{
    NativeEndpointPlan, NativeWireguardEndpointPlan, validate_wireguard_live_peer_create,
    validate_wireguard_live_peer_patch,
};
#[cfg(test)]
use x25519::{RFC7748_LOW_ORDER_POINTS, x25519_scalarmult};
pub use x25519::{derive_x25519_public_key, validate_x25519_public_key};
use x25519::{decode_strict_base64_32, is_all_zero};

/// Zeroized 32-byte `WireGuard` secret material whose `Debug` output is always redacted.
#[derive(Clone, Eq, PartialEq)]
pub struct WireguardSecret32([u8; 32]);

impl WireguardSecret32 {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Zeroize for WireguardSecret32 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for WireguardSecret32 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for WireguardSecret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Derives domain-separated redacted `WireGuard` peer `accountId`:
/// `wireguard:<SHA256("weneed-account-id:wireguard:" + peerPubKey_32B)_hex_12>`.
#[must_use]
pub fn wireguard_account_id(peer_public_key: &[u8; 32]) -> Box<str> {
    let mut material = Vec::with_capacity(28 + 32);
    material.extend_from_slice(b"weneed-account-id:wireguard:");
    material.extend_from_slice(peer_public_key);
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(10 + 12);
    out.push_str("wireguard:");
    for &b in digest.get(..6).unwrap_or(&[]) {
        if let Some(&hi) = HEX_LOWER.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX_LOWER.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
    out.into_boxed_str()
}

/// Inclusive range (`[min, max]`) parsed from scalar or `{"min", "max"}`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WireguardInclusiveRange {
    pub min: u64,
    pub max: u64,
}

impl WireguardInclusiveRange {
    #[must_use]
    pub const fn single(v: u64) -> Self {
        Self { min: v, max: v }
    }

    #[must_use]
    pub const fn range(min: u64, max: u64) -> Self {
        Self { min, max }
    }

    #[must_use]
    pub const fn is_fixed(&self, v: u64) -> bool {
        self.min == v && self.max == v
    }

    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireguardCpsToken {
    StaticBytes(Box<[u8]>),
    RandomBytes(usize),
    RandomDigits(usize),
    RandomChars(usize),
    UnixTimestampBE,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireguardSignaturePacketPlan {
    pub tokens: Box<[WireguardCpsToken]>,
    pub wire_len: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WireguardAmneziaJunkPlan {
    pub count: u16,
    pub min_bytes: u16,
    pub max_bytes: u16,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[allow(clippy::struct_field_names, reason = "byte unit suffix clarity matches JSON schema fields")]
pub struct WireguardAmneziaPaddingsPlan {
    pub init_bytes: u16,
    pub response_bytes: u16,
    pub cookie_bytes: u16,
    pub transport_bytes: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireguardAmneziaHeadersPlan {
    pub init: WireguardInclusiveRange,
    pub response: WireguardInclusiveRange,
    pub cookie: WireguardInclusiveRange,
    pub transport: WireguardInclusiveRange,
}

impl Default for WireguardAmneziaHeadersPlan {
    fn default() -> Self {
        Self {
            init: WireguardInclusiveRange::single(1),
            response: WireguardInclusiveRange::single(2),
            cookie: WireguardInclusiveRange::single(3),
            transport: WireguardInclusiveRange::single(4),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireguardAmneziaTimingsPlan {
    pub rekey_after_secs: WireguardInclusiveRange,
    pub rekey_timeout_secs: WireguardInclusiveRange,
    pub reject_after_secs: WireguardInclusiveRange,
    pub keepalive_timeout_secs: WireguardInclusiveRange,
    pub max_handshake_attempts: WireguardInclusiveRange,
}

impl Default for WireguardAmneziaTimingsPlan {
    fn default() -> Self {
        Self {
            rekey_after_secs: WireguardInclusiveRange::single(120),
            rekey_timeout_secs: WireguardInclusiveRange::single(5),
            reject_after_secs: WireguardInclusiveRange::single(180),
            keepalive_timeout_secs: WireguardInclusiveRange::single(10),
            max_handshake_attempts: WireguardInclusiveRange::single(18),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WireguardAmneziaPlan {
    pub junk: Option<WireguardAmneziaJunkPlan>,
    pub paddings: WireguardAmneziaPaddingsPlan,
    pub headers: WireguardAmneziaHeadersPlan,
    pub signature_packets: Box<[WireguardSignaturePacketPlan]>,
    pub header_protection_key: Option<WireguardSecret32>,
    pub content_padding_bytes: Option<WireguardInclusiveRange>,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    pub timings: WireguardAmneziaTimingsPlan,
}

impl WireguardAmneziaPlan {
    /// Whether any server-shared header/padding/HPK/trailer field alters `WireGuard` wire headers
    /// (mutually exclusive with non-zero Cloudflare WARP `peers[].reserved`).
    #[must_use]
    pub const fn mutates_wire_headers(&self) -> bool {
        self.paddings.init_bytes > 0
            || self.paddings.response_bytes > 0
            || self.paddings.cookie_bytes > 0
            || self.paddings.transport_bytes > 0
            || !self.headers.init.is_fixed(1)
            || !self.headers.response.is_fixed(2)
            || !self.headers.cookie.is_fixed(3)
            || !self.headers.transport.is_fixed(4)
            || self.header_protection_key.is_some()
            || self.random_trailers
    }
}

#[derive(Clone, Debug)]
pub struct WireguardListenPlan {
    pub address: IpAddr,
    pub port: u16,
    pub dual_stack: bool,
    pub access_control: Option<Arc<InboundAccessControl>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireguardPeerEndpointPlan {
    pub address: Host,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct WireguardPeerPlan {
    pub public_key: [u8; 32],
    pub preshared_key: WireguardSecret32,
    pub has_preshared_key: bool,
    pub endpoint: Option<WireguardPeerEndpointPlan>,
    pub allowed_ips: Box<[IpPrefix]>,
    pub persistent_keepalive_secs: WireguardInclusiveRange,
    pub reserved: [u8; 3],
    pub name: Box<str>,
    pub account_id: Box<str>,
    pub control: NativeAccountControl,
}

/// TCP congestion control algorithm for `endpoints[type = "wireguard"].settings.tcpCongestion`
/// when running on `stack: "weneed"`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WireguardTcpCongestion {
    #[default]
    Bbr,
    Cubic,
}

impl WireguardTcpCongestion {
    /// Canonical schema token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
        }
    }
}

/// Validated `WireGuard` endpoint settings (`endpoints[].settings` + endpoint metadata).
#[derive(Clone, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "represents independent WireGuard endpoint booleans"
)]
pub struct WireguardSettingsPlan {
    pub private_key: WireguardSecret32,
    pub local_public_key: [u8; 32],
    pub address: Box<[(IpAddr, u8)]>,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub listen: Box<[WireguardListenPlan]>,
    pub accept_inbound: bool,
    pub mtu: usize,
    pub mtu_explicit: bool,
    pub stack: NativeTunStack,
    pub tcp_congestion: WireguardTcpCongestion,
    pub tcp_relay: bool,
    pub udp_relay: bool,
    pub icmp_relay: bool,
    /// Concurrent routed echoes across all peers on this endpoint.
    pub max_icmp_echo_tasks: super::IcmpEchoLimit,
    pub domain_resolver_tag: Option<Box<str>>,
    pub domain_resolver_id: Option<DnsResolverId>,
    pub endpoint_refresh_secs: u64,
    pub workers: u64,
    pub udp_timeout_secs: Option<u64>,
    pub udp_nat: Option<NativeTunUdpNatPlan>,
    pub peers: Box<[WireguardPeerPlan]>,
    pub amnezia: WireguardAmneziaPlan,
}

/// Extracted `dial` compatibility metadata needed for `endpoints[type = "wireguard"]` validation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WireguardDialConstraints(u8);

impl WireguardDialConstraints {
    const HAS_DETOUR: u8 = 1 << 0;
    const HAS_BIND_ADDRESS: u8 = 1 << 1;
    const HAS_BIND_SOURCE_MODE: u8 = 1 << 2;
    const HAS_NETWORK_SELECTION: u8 = 1 << 3;

    const fn set(&mut self, bit: u8, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    const fn any(self) -> bool {
        self.0 != 0
    }
}

pub(super) struct WireguardParseCtx<'a> {
    pub(super) rule_sets: &'a mut RuleSets,
    pub(super) policy_refs: &'a mut PolicyReferences,
    pub(super) startup_now_ms: i64,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) default_udp_nat: Option<NativeTunUdpNatPlan>,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

/// Parses and validates a single `endpoints[]` item of `type: "wireguard"`.
#[allow(
    clippy::too_many_lines,
    reason = "parses all WireGuard endpoint settings, AmneziaWG options, peers, and UDP NAT inheritance"
)]
pub(super) fn parse_wireguard_settings(
    mut settings: JsonObject,
    dial: WireguardDialConstraints,
    ctx: &mut WireguardParseCtx<'_>,
) -> Result<WireguardSettingsPlan, ConfigError> {
    let WireguardParseCtx {
        rule_sets,
        policy_refs,
        startup_now_ms,
        default_udp_nat,
        warnings,
        ..
    } = ctx;
    let startup_now_ms = *startup_now_ms;
    let default_udp_nat = *default_udp_nat;
    // 1. privateKey (required 32B non-zero std base64; redacted)
    let priv_path = settings.field_path("privateKey");
    let priv_raw = required_string(&mut settings, "privateKey")?;
    let priv_bytes = decode_strict_base64_32(&priv_raw, &priv_path, "WireGuard privateKey")?;
    if is_all_zero(&priv_bytes) {
        return Err(invalid(
            &priv_path,
            "WireGuard privateKey cannot be all zeros",
        ));
    }
    let private_key = WireguardSecret32::from_bytes(priv_bytes);
    let local_public_key = derive_x25519_public_key(private_key.as_bytes());

    // 2. address (required non-empty deduplicated CIDR array preserving host bits)
    let addr_path = settings.field_path("address");
    let raw_addrs = take_array(&mut settings, "address")?;
    if raw_addrs.is_empty() {
        return Err(invalid(
            &addr_path,
            "WireGuard settings.address must be a non-empty array of CIDR strings",
        ));
    }
    let mut address = Vec::with_capacity(raw_addrs.len());
    let mut seen_addr = HashSet::new();
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    for (idx, val) in raw_addrs.into_iter().enumerate() {
        let ep = format!("{addr_path}[{idx}]");
        let text = val
            .as_str()
            .ok_or_else(|| wrong_type(ep.clone(), "string"))?;
        let (ip, prefix) = parse_host_cidr(text, &ep)?;
        if !seen_addr.insert(ip) {
            return Err(invalid(&ep, "duplicate IP in WireGuard settings.address"));
        }
        match ip {
            IpAddr::V4(_) => has_ipv4 = true,
            IpAddr::V6(_) => has_ipv6 = true,
        }
        address.push((ip, prefix));
    }

    // 3. listen (optional single object or non-empty array)
    let listen = parse_listen_field(&mut settings, dial, rule_sets, warnings)?;

    // 4. acceptInbound (defaults true if listen configured, else false)
    let has_listen = !listen.is_empty();
    let accept_inbound = optional_bool(&mut settings, "acceptInbound")?.unwrap_or(has_listen);

    // 5. amnezia (parse early for MTU padding checks and WARP coexistence check)
    let amnezia = parse_amnezia(take_object(&mut settings, "amnezia")?, warnings)?;

    // 6. mtu defaults to 1408. The range is 1280..=65535 with IPv6 and 576..=65535 otherwise.
    let mtu_path = settings.field_path("mtu");
    let default_mtu = 1408;
    let (mtu, mtu_explicit) = if let Some(val) = settings.take_exact("mtu") {
        let raw = integer(&mtu_path, &val)?;
        let min_mtu = if has_ipv6 { 1280 } else { 576 };
        if raw < min_mtu || raw > 65535 {
            return Err(invalid(
                &mtu_path,
                if has_ipv6 {
                    "WireGuard settings.mtu must be in 1280..=65535 when IPv6 is configured"
                } else {
                    "WireGuard settings.mtu must be in 576..=65535 for IPv4-only tunnels"
                },
            ));
        }
        (usize::try_from(raw).unwrap_or(default_mtu), true)
    } else {
        (default_mtu, false)
    };
    if amnezia.paddings.transport_bytes > 0
        && mtu + 80 + usize::from(amnezia.paddings.transport_bytes) > 1500
    {
        warnings.push(ConfigWarning {
            path: mtu_path,
            message: "WireGuard mtu + 80 + amnezia.paddings.transportBytes exceeds 1500 bytes and may trigger outer UDP fragmentation".into(),
        });
    }

    // 6b. stack (symmetric with tun.settings.stack; defaults to "weneed", accepts "weneed" | "smoltcp")
    let stack = tun::parse_stack(&mut settings)?;

    // 6c. tcpCongestion (only valid with stack: "weneed"; defaults to "bbr", accepts "bbr" | "cubic")
    let tcp_congestion = parse_tcp_congestion(&mut settings, stack)?;

    // 7. tcpRelay / udpRelay / icmpRelay (default all true; forbid all false)
    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let icmp_relay = optional_bool(&mut settings, "icmpRelay")?.unwrap_or(true);
    let echo_limit_explicit = settings.get_exact("maxIcmpEchoTasks").is_some();
    let max_icmp_echo_tasks =
        super::IcmpEchoLimit::required(&mut settings, super::IcmpEchoLimit::ENDPOINT)?;
    if echo_limit_explicit && (!accept_inbound || !icmp_relay) {
        warnings.push(ConfigWarning {
            path: settings.field_path("maxIcmpEchoTasks"),
            message: "WireGuard maxIcmpEchoTasks is inactive without acceptInbound and icmpRelay"
                .into(),
        });
    }
    if !tcp_relay && !udp_relay && !icmp_relay {
        return Err(invalid(
            settings.field_path("tcpRelay"),
            "WireGuard tcpRelay, udpRelay, and icmpRelay cannot all be false",
        ));
    }

    // 8. domainResolver (inner tunnel domain DNS tag; resolved against dns.resolvers in mod.rs)
    let resolver_path = settings.field_path("domainResolver");
    let domain_resolver_tag = optional_string(&mut settings, "domainResolver")?;
    if let Some(ref tag) = domain_resolver_tag
        && tag.is_empty()
    {
        return Err(invalid(&resolver_path, "domainResolver tag cannot be empty"));
    }

    // 9. endpointRefreshSecs & workers
    let refresh_path = settings.field_path("endpointRefreshSecs");
    let endpoint_refresh_secs = match settings.take_exact("endpointRefreshSecs") {
        None => 0,
        Some(v) => integer(&refresh_path, &v)?,
    };
    let workers_path = settings.field_path("workers");
    let workers = match settings.take_exact("workers") {
        None => 0,
        Some(v) => integer(&workers_path, &v)?,
    };

    // 10. udpTimeoutSecs & udpNat (ignored with warning if acceptInbound == false)
    let udp_timeout_path = settings.field_path("udpTimeoutSecs");
    let mut udp_timeout_secs = settings
        .take_exact("udpTimeoutSecs")
        .map(|v| integer(&udp_timeout_path, &v))
        .transpose()?;
    if udp_timeout_secs.is_some() && !accept_inbound {
        warnings.push(ConfigWarning {
            path: udp_timeout_path,
            message: "WireGuard settings.udpTimeoutSecs is ignored while acceptInbound is false"
                .into(),
        });
        udp_timeout_secs = None;
    }

    let udp_nat_path = settings.field_path("udpNat");
    let explicit_udp_nat = tun::parse_udp_nat(take_object(&mut settings, "udpNat")?)?;
    let udp_nat = if !accept_inbound {
        if explicit_udp_nat.is_some() {
            warnings.push(ConfigWarning {
                path: udp_nat_path,
                message: "WireGuard settings.udpNat is ignored while acceptInbound is false".into(),
            });
        }
        None
    } else if let Some(plan) = explicit_udp_nat {
        Some(plan)
    } else {
        default_udp_nat
    };

    // 11. peers
    let peers_path = settings.field_path("peers");
    let has_peers_key = settings.get_exact("peers").is_some();
    let raw_peers = take_array(&mut settings, "peers")?;
    if raw_peers.is_empty() {
        if !accept_inbound {
            return Err(invalid(
                &peers_path,
                "WireGuard settings.peers must be a non-empty array when acceptInbound is false",
            ));
        }
        warnings.push(ConfigWarning {
            path: peers_path.clone(),
            message: if has_peers_key {
                "WireGuard endpoint starts with an empty peers list; no peer will be accepted until added via API"
            } else {
                "WireGuard endpoint omits settings.peers; defaulting to empty peer table"
            }
            .into(),
        });
    }

    let mut peers = Vec::with_capacity(raw_peers.len());
    let mut seen_pubkeys: HashSet<[u8; 32]> = HashSet::new();
    let mut global_allowed_cidrs: HashSet<IpPrefix> = HashSet::new();

    let peer_opts = PeerParseOptions {
        local_public_key: &local_public_key,
        accept_inbound,
        has_listen,
        has_detour: dial.has(WireguardDialConstraints::HAS_DETOUR),
        amnezia: &amnezia,
        startup_now_ms,
    };
    let mut peer_state = PeerParseState {
        seen_pubkeys: &mut seen_pubkeys,
        global_allowed_cidrs: &mut global_allowed_cidrs,
        policy_refs,
        warnings,
    };

    for (idx, val) in raw_peers.into_iter().enumerate() {
        let p_path = format!("{peers_path}[{idx}]");
        let mut p_obj = JsonObject::from_value(val, p_path)?;
        let peer = parse_peer(&mut p_obj, &peer_opts, &mut peer_state)?;
        p_obj.finish()?;
        peers.push(peer);
    }

    if endpoint_refresh_secs > 0
        && peers.iter().all(|p| {
            p.endpoint
                .as_ref()
                .is_none_or(|e| matches!(e.address, Host::Ip(_)))
        })
    {
        warnings.push(ConfigWarning {
            path: refresh_path,
            message: "WireGuard endpointRefreshSecs > 0 has no effect when no peer specifies a domain endpoint".into(),
        });
    }

    settings.finish()?;

    Ok(WireguardSettingsPlan {
        private_key,
        local_public_key,
        address: address.into_boxed_slice(),
        has_ipv4,
        has_ipv6,
        listen: listen.into_boxed_slice(),
        accept_inbound,
        mtu,
        mtu_explicit,
        stack,
        tcp_congestion,
        tcp_relay,
        udp_relay,
        icmp_relay,
        max_icmp_echo_tasks,
        domain_resolver_tag: domain_resolver_tag.map(String::into_boxed_str),
        domain_resolver_id: None,
        endpoint_refresh_secs,
        workers,
        udp_timeout_secs,
        udp_nat,
        peers: peers.into_boxed_slice(),
        amnezia,
    })
}

fn parse_tcp_congestion(
    settings: &mut JsonObject,
    stack: NativeTunStack,
) -> Result<WireguardTcpCongestion, ConfigError> {
    let path = settings.field_path("tcpCongestion");
    let Some(raw) = optional_string(settings, "tcpCongestion")? else {
        return Ok(WireguardTcpCongestion::Bbr);
    };
    let parsed = match raw.as_str() {
        "bbr" => WireguardTcpCongestion::Bbr,
        "cubic" => WireguardTcpCongestion::Cubic,
        _ => {
            return Err(invalid(
                &path,
                "WireGuard settings.tcpCongestion must be \"bbr\" or \"cubic\"",
            ));
        }
    };
    if stack != NativeTunStack::Weneed {
        return Err(invalid(
            &path,
            "WireGuard settings.tcpCongestion requires stack \"weneed\" and is not supported with stack \"smoltcp\"",
        ));
    }
    Ok(parsed)
}

struct PeerParseOptions<'a> {
    local_public_key: &'a [u8; 32],
    accept_inbound: bool,
    has_listen: bool,
    has_detour: bool,
    amnezia: &'a WireguardAmneziaPlan,
    startup_now_ms: i64,
}

struct PeerParseState<'a> {
    seen_pubkeys: &'a mut HashSet<[u8; 32]>,
    global_allowed_cidrs: &'a mut HashSet<IpPrefix>,
    policy_refs: &'a mut PolicyReferences,
    warnings: &'a mut Vec<ConfigWarning>,
}

#[allow(
    clippy::too_many_lines,
    reason = "validates WireGuard peer keys, allowedIps, endpoint, keepalive, reserved bytes, and account control"
)]
fn parse_peer(
    peer: &mut JsonObject,
    opts: &PeerParseOptions<'_>,
    state: &mut PeerParseState<'_>,
) -> Result<WireguardPeerPlan, ConfigError> {
    let PeerParseOptions {
        local_public_key,
        accept_inbound,
        has_listen,
        has_detour,
        amnezia,
        startup_now_ms,
    } = *opts;
    let PeerParseState {
        seen_pubkeys,
        global_allowed_cidrs,
        policy_refs,
        warnings,
    } = state;
    let pk_path = peer.field_path("publicKey");
    let pk_raw = required_string(peer, "publicKey")?;
    let public_key = decode_strict_base64_32(&pk_raw, &pk_path, "WireGuard peer publicKey")?;
    if let Err(reason) = validate_x25519_public_key(&public_key) {
        return Err(invalid(&pk_path, reason));
    }
    if public_key == *local_public_key {
        return Err(invalid(
            &pk_path,
            "WireGuard peer publicKey cannot match local privateKey derived publicKey",
        ));
    }
    if !seen_pubkeys.insert(public_key) {
        return Err(invalid(
            &pk_path,
            "duplicate WireGuard peer publicKey within the same endpoint",
        ));
    }

    let psk_path = peer.field_path("preSharedKey");
    let (preshared_key, has_preshared_key) = match optional_string(peer, "preSharedKey")? {
        None => (WireguardSecret32::from_bytes([0; 32]), false),
        Some(raw) => {
            if raw.is_empty() {
                return Err(invalid(
                    &psk_path,
                    "WireGuard preSharedKey cannot be empty when specified",
                ));
            }
            let bytes = decode_strict_base64_32(&raw, &psk_path, "WireGuard peer preSharedKey")?;
            if is_all_zero(&bytes) {
                return Err(invalid(
                    &psk_path,
                    "WireGuard preSharedKey cannot be all zeros when explicitly set",
                ));
            }
            (WireguardSecret32::from_bytes(bytes), true)
        }
    };

    let ep_path = peer.field_path("endpoint");
    let endpoint = if let Some(mut ep_obj) = take_object(peer, "endpoint")? {
        let addr_path = ep_obj.field_path("address");
        let addr_raw = required_string(&mut ep_obj, "address")?;
        let address = rules::host(&addr_raw, &addr_path)?;
        let port_path = ep_obj.field_path("port");
        let port = rules::port(&required(&mut ep_obj, "port")?, &port_path)?;
        ep_obj.finish()?;
        Some(WireguardPeerEndpointPlan { address, port })
    } else {
        if !accept_inbound || has_detour || !has_listen {
            return Err(invalid(
                &ep_path,
                "WireGuard peer.endpoint is required unless acceptInbound is true and listen is configured without dial.detour",
            ));
        }
        None
    };

    let allowed_path = peer.field_path("allowedIps");
    let raw_allowed = match peer.take_exact("allowedIps") {
        None => {
            return Err(missing(peer, "allowedIps"));
        }
        Some(Value::Array(vals)) => vals,
        Some(_) => return Err(wrong_type(&allowed_path, "array")),
    };
    if raw_allowed.is_empty() {
        return Err(invalid(
            &allowed_path,
            "WireGuard peer.allowedIps is always required and must be non-empty",
        ));
    }
    let mut peer_cidrs = Vec::with_capacity(raw_allowed.len());
    let mut peer_local_dedup = HashSet::new();
    for (ci, cv) in raw_allowed.into_iter().enumerate() {
        let cp = format!("{allowed_path}[{ci}]");
        let s = cv.as_str().ok_or_else(|| wrong_type(cp.clone(), "string"))?;
        let cidr = tun::parse_cidr_string(s, &cp)?;
        if peer_local_dedup.insert(cidr) {
            if !global_allowed_cidrs.insert(cidr) {
                return Err(invalid(
                    &cp,
                    "duplicate normalized WireGuard allowedIps CIDR across distinct peers on the same endpoint",
                ));
            }
            peer_cidrs.push(cidr);
        }
    }

    let ka_path = peer.field_path("persistentKeepaliveSecs");
    let persistent_keepalive_secs = match peer.take_exact("persistentKeepaliveSecs") {
        None => WireguardInclusiveRange::single(0),
        Some(v) => parse_keepalive_value(v, &ka_path)?,
    };
    if has_detour && accept_inbound && persistent_keepalive_secs.is_fixed(0) {
        warnings.push(ConfigWarning {
            path: ka_path,
            message: "Site-to-Site / acceptInbound WireGuard over dial.detour should enable non-zero persistentKeepaliveSecs to maintain proxy return mapping".into(),
        });
    }

    let reserved_path = peer.field_path("reserved");
    let reserved = match peer.take_exact("reserved") {
        None => [0, 0, 0],
        Some(val) => parse_reserved(val, &reserved_path)?,
    };
    if reserved != [0, 0, 0] && amnezia.mutates_wire_headers() {
        return Err(invalid(
            &reserved_path,
            "non-zero WireGuard WARP reserved bytes are mutually exclusive with AmneziaWG server-side wire header options (paddings, non-default headers, headerProtectionKey, randomTrailers)",
        ));
    }

    let name = optional_string(peer, "name")?.unwrap_or_default().into_boxed_str();

    let has_account_fields = peer.get_exact("policy").is_some()
        || peer.get_exact("enabled").is_some()
        || peer.get_exact("notBefore").is_some()
        || peer.get_exact("expiresAt").is_some();
    let mut control = parse_account_control(peer, policy_refs, startup_now_ms, warnings)?;
    if has_account_fields && !accept_inbound {
        warnings.push(ConfigWarning {
            path: peer.path().to_owned(),
            message: "WireGuard peer policy/enabled/notBefore/expiresAt are ignored when acceptInbound is false".into(),
        });
        control = NativeAccountControl::default();
    }

    let account_id = wireguard_account_id(&public_key);

    Ok(WireguardPeerPlan {
        public_key,
        preshared_key,
        has_preshared_key,
        endpoint,
        allowed_ips: peer_cidrs.into_boxed_slice(),
        persistent_keepalive_secs,
        reserved,
        name,
        account_id,
        control,
    })
}

pub(super) fn parse_keepalive_value(val: Value, path: &str) -> Result<WireguardInclusiveRange, ConfigError> {
    match val {
        Value::Object(map) => {
            let obj = JsonObject::from_value(Value::Object(map), path.to_owned())?;
            parse_positive_u64_range_obj(obj, 1, 65535, "persistentKeepaliveSecs")
        }
        other => {
            let n = integer(path, &other)?;
            if n > 65535 {
                return Err(invalid(path, "persistentKeepaliveSecs must be in 0..=65535"));
            }
            Ok(WireguardInclusiveRange::single(n))
        }
    }
}

fn parse_listen_field(
    settings: &mut JsonObject,
    dial: WireguardDialConstraints,
    rule_sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Vec<WireguardListenPlan>, ConfigError> {
    let path = settings.field_path("listen");
    let Some(raw) = settings.take_exact("listen") else {
        return Ok(Vec::new());
    };
    if dial.any() {
        return Err(invalid(
            &path,
            "WireGuard settings.listen cannot be combined with dial.detour, dial.bindAddress4/6, dial.bindSourceMode, or dial.networkSelection",
        ));
    }

    let items: Vec<(String, Value)> = match raw {
        Value::Object(_) => vec![(path, raw)],
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(invalid(
                    &path,
                    "WireGuard settings.listen array cannot be empty",
                ));
            }
            arr.into_iter()
                .enumerate()
                .map(|(i, v)| (format!("{path}[{i}]"), v))
                .collect()
        }
        _ => return Err(wrong_type(&path, "object or array")),
    };

    let mut out = Vec::with_capacity(items.len());
    for (item_path, val) in items {
        let mut obj = JsonObject::from_value(val, item_path)?;
        for forbidden in ["unixPath", "networks", "acceptProxyProtocol"] {
            if obj.get_exact(forbidden).is_some() {
                return Err(invalid(
                    obj.field_path(forbidden),
                    "WireGuard settings.listen is pure UDP and forbids unixPath/networks/acceptProxyProtocol",
                ));
            }
        }
        let addr_path = obj.field_path("address");
        let address = match optional_string(&mut obj, "address")? {
            None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Some(s) => {
                if s.is_empty() {
                    return Err(invalid(&addr_path, "listen.address cannot be empty"));
                }
                let parsed = s
                    .parse::<IpAddr>()
                    .map_err(|_| invalid(&addr_path, "expected literal IP address in listen.address"))?;
                if matches!(parsed, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
                    return Err(invalid(&addr_path, "IPv4-mapped IPv6 address is disallowed"));
                }
                parsed.to_canonical()
            }
        };
        let port_path = obj.field_path("port");
        let port = rules::port(&required(&mut obj, "port")?, &port_path)?;
        let ds_path = obj.field_path("dualStack");
        let dual_stack = match optional_bool(&mut obj, "dualStack")? {
            Some(ds) => {
                if address != IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                    return Err(invalid(
                        &ds_path,
                        "dualStack is only allowed when listen.address is \"::\" (or omitted)",
                    ));
                }
                ds
            }
            None => address == IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let access_control = take_object(&mut obj, "accessControl")?
            .map(|ac| access_control::parse(ac, rule_sets, warnings))
            .transpose()?
            .flatten();
        obj.finish()?;

        for prev in &out {
            if udp_listeners_collide(prev, address, port, dual_stack) {
                return Err(invalid(
                    &port_path,
                    "WireGuard listen socket collides with another listen entry on this endpoint",
                ));
            }
        }
        out.push(WireguardListenPlan {
            address,
            port,
            dual_stack,
            access_control,
        });
    }
    Ok(out)
}

pub(super) fn udp_listeners_collide(
    a: &WireguardListenPlan,
    b_addr: IpAddr,
    b_port: u16,
    b_dual_stack: bool,
) -> bool {
    if a.port != b_port {
        return false;
    }
    let covers_v4 = |addr: IpAddr, ds: bool| -> bool {
        matches!(addr, IpAddr::V4(_)) || (addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && ds)
    };
    let covers_v6 = |addr: IpAddr| -> bool { matches!(addr, IpAddr::V6(_)) };

    let a_v4_wild = a.address == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        || (a.address == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && a.dual_stack);
    let b_v4_wild =
        b_addr == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) || (b_addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && b_dual_stack);
    let a_v6_wild = a.address == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let b_v6_wild = b_addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED);

    if a.address == b_addr {
        return true;
    }
    if (a_v4_wild && covers_v4(b_addr, b_dual_stack)) || (b_v4_wild && covers_v4(a.address, a.dual_stack)) {
        return true;
    }
    if (a_v6_wild && covers_v6(b_addr)) || (b_v6_wild && covers_v6(a.address)) {
        return true;
    }
    false
}

pub(super) fn parse_reserved(val: Value, path: &str) -> Result<[u8; 3], ConfigError> {
    match val {
        Value::String(s) => {
            let decoded = Base64::decode_vec(&s)
                .map_err(|_| invalid(path, "WireGuard reserved string must be strict standard Base64"))?;
            decoded
                .try_into()
                .map_err(|_| invalid(path, "WireGuard reserved Base64 must decode to exact 3 bytes"))
        }
        Value::Array(arr) => {
            if arr.len() != 3 {
                return Err(invalid(path, "WireGuard reserved array must contain exact 3 integers"));
            }
            let mut out = [0u8; 3];
            for (i, (slot, item)) in out.iter_mut().zip(arr).enumerate() {
                let ip = format!("{path}[{i}]");
                let n = integer(&ip, &item)?;
                *slot = u8::try_from(n)
                    .map_err(|_| invalid(&ip, "WireGuard reserved byte must be in 0..=255"))?;
            }
            Ok(out)
        }
        _ => Err(wrong_type(path, "3-byte integer array or Base64 string")),
    }
}

#[allow(clippy::too_many_lines, reason = "validates all AmneziaWG v1.0-v3.1 fields")]
fn parse_amnezia(
    amz_opt: Option<JsonObject>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<WireguardAmneziaPlan, ConfigError> {
    let Some(mut amz) = amz_opt else {
        return Ok(WireguardAmneziaPlan::default());
    };
    let amz_path = amz.path().to_owned();
    for legacy in ["j1", "j2", "j3", "itime"] {
        if amz.get_exact(legacy).is_some() {
            return Err(invalid(
                amz.field_path(legacy),
                "deprecated AmneziaWG v1.5 beta field is rejected; use AmneziaWG v2/v3 fields instead",
            ));
        }
    }

    let is_empty_amz = ["junk", "paddings", "headers", "signaturePackets", "headerProtectionKey", "contentPaddingBytes", "randomTrailers", "disableCookies", "timings"]
        .iter()
        .all(|k| amz.get_exact(k).is_none());

    let junk = if let Some(mut j) = take_object(&mut amz, "junk")? {
        let cnt_path = j.field_path("count");
        let cnt = match j.take_exact("count") {
            None => 0,
            Some(v) => {
                let n = integer(&cnt_path, &v)?;
                u16::try_from(n)
                    .ok()
                    .filter(|&x| x <= 128)
                    .ok_or_else(|| invalid(&cnt_path, "amnezia.junk.count must be in 0..=128"))?
            }
        };
        let min_path = j.field_path("minBytes");
        let min_b = match j.take_exact("minBytes") {
            None => 0,
            Some(v) => u16::try_from(integer(&min_path, &v)?)
                .map_err(|_| invalid(&min_path, "amnezia.junk.minBytes must fit in 0..=65535"))?,
        };
        let max_path = j.field_path("maxBytes");
        let max_b = match j.take_exact("maxBytes") {
            None => min_b,
            Some(v) => u16::try_from(integer(&max_path, &v)?)
                .map_err(|_| invalid(&max_path, "amnezia.junk.maxBytes must fit in 0..=65535"))?,
        };
        if min_b > max_b {
            return Err(invalid(&min_path, "amnezia.junk.minBytes cannot exceed maxBytes"));
        }
        if cnt > 0 && max_b == 0 {
            return Err(invalid(&max_path, "amnezia.junk.maxBytes must be positive when count > 0"));
        }
        if cnt > 0 && max_b >= 1472 {
            warnings.push(ConfigWarning {
                path: max_path,
                message: "amnezia.junk.maxBytes >= 1472 may cause IP fragmentation".into(),
            });
        }
        j.finish()?;
        Some(WireguardAmneziaJunkPlan {
            count: cnt,
            min_bytes: min_b,
            max_bytes: max_b,
        })
    } else {
        None
    };

    let paddings_path = amz.field_path("paddings");
    let mut has_explicit_paddings = false;
    let paddings = if let Some(mut p) = take_object(&mut amz, "paddings")? {
        has_explicit_paddings = true;
        let out = WireguardAmneziaPaddingsPlan {
            init_bytes: parse_opt_u16(&mut p, "initBytes")?,
            response_bytes: parse_opt_u16(&mut p, "responseBytes")?,
            cookie_bytes: parse_opt_u16(&mut p, "cookieBytes")?,
            transport_bytes: parse_opt_u16(&mut p, "transportBytes")?,
        };
        p.finish()?;
        out
    } else {
        WireguardAmneziaPaddingsPlan::default()
    };

    let headers_path = amz.field_path("headers");
    let headers = if let Some(mut h) = take_object(&mut amz, "headers")? {
        let out = WireguardAmneziaHeadersPlan {
            init: parse_opt_u32_or_range(&mut h, "init", 1)?,
            response: parse_opt_u32_or_range(&mut h, "response", 2)?,
            cookie: parse_opt_u32_or_range(&mut h, "cookie", 3)?,
            transport: parse_opt_u32_or_range(&mut h, "transport", 4)?,
        };
        h.finish()?;
        let all = [out.init, out.response, out.cookie, out.transport];
        for (i, left) in all.iter().enumerate() {
            for right in all.get(i + 1..).unwrap_or(&[]) {
                if left.overlaps(right) {
                    return Err(invalid(
                        &headers_path,
                        "amnezia.headers H1/H2/H3/H4 ranges must be pairwise disjoint",
                    ));
                }
            }
        }
        out
    } else {
        WireguardAmneziaHeadersPlan::default()
    };

    let sig_path = amz.field_path("signaturePackets");
    let signature_packets = if amz.get_exact("signaturePackets").is_some() {
        let arr = take_array(&mut amz, "signaturePackets")?;
        if arr.is_empty() || arr.len() > 5 {
            return Err(invalid(
                &sig_path,
                "amnezia.signaturePackets must contain 1..=5 CPS packet definitions",
            ));
        }
        let mut parsed = Vec::with_capacity(arr.len());
        for (i, v) in arr.into_iter().enumerate() {
            let sp = format!("{sig_path}[{i}]");
            let s = v.as_str().ok_or_else(|| wrong_type(sp.clone(), "string"))?;
            let spec = parse_cps_signature_packet(s, &sp)?;
            if spec.wire_len >= 1472 {
                warnings.push(ConfigWarning {
                    path: sp,
                    message: "amnezia.signaturePackets computed packet length >= 1472 may cause IP fragmentation".into(),
                });
            }
            parsed.push(spec);
        }
        parsed.into_boxed_slice()
    } else {
        Box::new([])
    };

    let hpk_path = amz.field_path("headerProtectionKey");
    let header_protection_key = match optional_string(&mut amz, "headerProtectionKey")? {
        None => None,
        Some(raw) => {
            if raw.is_empty() {
                return Err(invalid(&hpk_path, "headerProtectionKey cannot be empty"));
            }
            let bytes = decode_strict_base64_32(&raw, &hpk_path, "amnezia.headerProtectionKey")?;
            if is_all_zero(&bytes) {
                return Err(invalid(
                    &hpk_path,
                    "amnezia.headerProtectionKey cannot be all zeros",
                ));
            }
            if !has_explicit_paddings
                || paddings.init_bytes < 12
                || paddings.response_bytes < 12
                || paddings.cookie_bytes < 12
                || paddings.transport_bytes < 12
            {
                return Err(invalid(
                    &paddings_path,
                    "amnezia.headerProtectionKey requires all four paddings (initBytes, responseBytes, cookieBytes, transportBytes) >= 12",
                ));
            }
            Some(WireguardSecret32::from_bytes(bytes))
        }
    };

    let cp_path = amz.field_path("contentPaddingBytes");
    let content_padding_bytes = amz
        .take_exact("contentPaddingBytes")
        .map(|v| match v {
            Value::Object(map) => {
                let obj = JsonObject::from_value(Value::Object(map), cp_path.clone())?;
                parse_positive_u64_range_obj(obj, 0, 65535, "contentPaddingBytes")
            }
            other => {
                let n = integer(&cp_path, &other)?;
                if n > 65535 {
                    return Err(invalid(&cp_path, "contentPaddingBytes must be in 0..=65535"));
                }
                Ok(WireguardInclusiveRange::single(n))
            }
        })
        .transpose()?;

    let random_trailers = optional_bool(&mut amz, "randomTrailers")?.unwrap_or(false);
    let disable_cookies_path = amz.field_path("disableCookies");
    let disable_cookies = optional_bool(&mut amz, "disableCookies")?.unwrap_or(false);
    if disable_cookies {
        warnings.push(ConfigWarning {
            path: disable_cookies_path,
            message: "amnezia.disableCookies is enabled; WireGuard handshake flood & DoS cookie rate limiting are disabled".into(),
        });
    }

    let timings = if let Some(mut t) = take_object(&mut amz, "timings")? {
        let rekey_after_secs = parse_opt_timing(&mut t, "rekeyAfterSecs", 120)?;
        let rekey_timeout_secs = parse_opt_timing(&mut t, "rekeyTimeoutSecs", 5)?;
        let reject_after_secs = parse_opt_timing(&mut t, "rejectAfterSecs", 180)?;
        let keepalive_timeout_secs = parse_opt_timing(&mut t, "keepaliveTimeoutSecs", 10)?;
        let max_handshake_attempts = parse_opt_timing(&mut t, "maxHandshakeAttempts", 18)?;
        if rekey_after_secs.max >= reject_after_secs.min {
            warnings.push(ConfigWarning {
                path: t.path().to_owned(),
                message: "amnezia.timings.rekeyAfterSecs.max >= rejectAfterSecs.min; keys may expire before rotation".into(),
            });
        }
        t.finish()?;
        WireguardAmneziaTimingsPlan {
            rekey_after_secs,
            rekey_timeout_secs,
            reject_after_secs,
            keepalive_timeout_secs,
            max_handshake_attempts,
        }
    } else {
        WireguardAmneziaTimingsPlan::default()
    };

    amz.finish()?;
    if is_empty_amz {
        warnings.push(ConfigWarning {
            path: amz_path,
            message: "empty settings.amnezia {} object behaves identically to standard WireGuard".into(),
        });
    }

    Ok(WireguardAmneziaPlan {
        junk,
        paddings,
        headers,
        signature_packets,
        header_protection_key,
        content_padding_bytes,
        random_trailers,
        disable_cookies,
        timings,
    })
}

fn parse_opt_u16(obj: &mut JsonObject, field: &str) -> Result<u16, ConfigError> {
    let path = obj.field_path(field);
    match obj.take_exact(field) {
        None => Ok(0),
        Some(v) => u16::try_from(integer(&path, &v)?)
            .map_err(|_| invalid(&path, "padding bytes must be in 0..=65535")),
    }
}

fn parse_opt_u32_or_range(
    obj: &mut JsonObject,
    field: &str,
    default: u32,
) -> Result<WireguardInclusiveRange, ConfigError> {
    let path = obj.field_path(field);
    match obj.take_exact(field) {
        None => Ok(WireguardInclusiveRange::single(u64::from(default))),
        Some(Value::Object(map)) => {
            let inner = JsonObject::from_value(Value::Object(map), path)?;
            parse_positive_u64_range_obj(inner, 0, u64::from(u32::MAX), field)
        }
        Some(v) => {
            let n = integer(&path, &v)?;
            if n > u64::from(u32::MAX) {
                return Err(invalid(&path, "header value must fit in u32"));
            }
            Ok(WireguardInclusiveRange::single(n))
        }
    }
}

fn parse_opt_timing(
    obj: &mut JsonObject,
    field: &str,
    default: u64,
) -> Result<WireguardInclusiveRange, ConfigError> {
    let path = obj.field_path(field);
    match obj.take_exact(field) {
        None => Ok(WireguardInclusiveRange::single(default)),
        Some(Value::Object(map)) => {
            let inner = JsonObject::from_value(Value::Object(map), path)?;
            parse_positive_u64_range_obj(inner, 1, u64::from(u32::MAX), field)
        }
        Some(v) => {
            let n = integer(&path, &v)?;
            if n == 0 || n > u64::from(u32::MAX) {
                return Err(invalid(&path, "timing parameter must be positive"));
            }
            Ok(WireguardInclusiveRange::single(n))
        }
    }
}

pub(super) fn parse_positive_u64_range_obj(
    mut obj: JsonObject,
    min_allowed: u64,
    max_allowed: u64,
    _field_name: &str,
) -> Result<WireguardInclusiveRange, ConfigError> {
    let min_path = obj.field_path("min");
    let min_v = integer(&min_path, &required(&mut obj, "min")?)?;
    let max_path = obj.field_path("max");
    let max_v = integer(&max_path, &required(&mut obj, "max")?)?;
    obj.finish()?;
    if min_v < min_allowed || max_v > max_allowed || min_v > max_v {
        return Err(invalid(
            &min_path,
            "range must satisfy min_allowed <= min <= max <= max_allowed",
        ));
    }
    Ok(WireguardInclusiveRange::range(min_v, max_v))
}

fn parse_cps_signature_packet(
    spec: &str,
    path: &str,
) -> Result<WireguardSignaturePacketPlan, ConfigError> {
    let mut tokens = Vec::new();
    let mut wire_len = 0usize;
    let mut rest = spec;

    while !rest.is_empty() {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        let Some(after_open) = trimmed.strip_prefix('<') else {
            return Err(invalid(
                path,
                "invalid CPS signaturePacket: non-whitespace text outside <...> tags",
            ));
        };
        let Some(close_idx) = after_open.find('>') else {
            return Err(invalid(path, "unclosed <...> tag in CPS signaturePacket"));
        };
        let inner = after_open[..close_idx].trim();
        rest = &after_open[close_idx + 1..];

        if inner == "t" {
            tokens.push(WireguardCpsToken::UnixTimestampBE);
            wire_len += 4;
            continue;
        }
        if matches!(inner, "d" | "ds" | "dz") || inner.starts_with("d ") || inner.starts_with("ds ") || inner.starts_with("dz ") {
            return Err(invalid(
                path,
                "legacy payload wrapper tags <d>/<ds>/<dz> are forbidden in signaturePackets",
            ));
        }

        let mut parts = inner.split_whitespace();
        let Some(cmd) = parts.next() else {
            return Err(invalid(path, "empty <> tag in CPS signaturePacket"));
        };
        let Some(arg) = parts.next() else {
            return Err(invalid(path, "missing argument in CPS tag"));
        };
        if parts.next().is_some() {
            return Err(invalid(path, "unexpected extra argument in CPS tag"));
        }

        match cmd {
            "b" => {
                let hex = arg
                    .strip_prefix("0x")
                    .or_else(|| arg.strip_prefix("0X"))
                    .ok_or_else(|| invalid(path, "<b 0x...> CPS tag must start with 0x"))?;
                if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid(
                        path,
                        "<b 0x...> CPS tag requires non-empty even-length hexadecimal bytes",
                    ));
                }
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                for pair in hex.as_bytes().as_chunks::<2>().0 {
                    let s = std::str::from_utf8(pair).map_err(|_| {
                        invalid(
                            path,
                            "<b 0x...> CPS tag requires non-empty even-length hexadecimal bytes",
                        )
                    })?;
                    let b = u8::from_str_radix(s, 16).map_err(|_| {
                        invalid(
                            path,
                            "<b 0x...> CPS tag requires non-empty even-length hexadecimal bytes",
                        )
                    })?;
                    bytes.push(b);
                }
                wire_len = wire_len.saturating_add(bytes.len());
                tokens.push(WireguardCpsToken::StaticBytes(bytes.into_boxed_slice()));
            }
            "r" | "rd" | "rc" => {
                let n = arg
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| (1..=65535).contains(&n))
                    .ok_or_else(|| invalid(path, "CPS random tag length must be in 1..=65535"))?;
                wire_len = wire_len.saturating_add(n);
                tokens.push(match cmd {
                    "r" => WireguardCpsToken::RandomBytes(n),
                    "rd" => WireguardCpsToken::RandomDigits(n),
                    _ => WireguardCpsToken::RandomChars(n),
                });
            }
            _ => {
                return Err(invalid(path, "unknown tag in CPS signaturePacket"));
            }
        }
    }

    if tokens.is_empty() {
        return Err(invalid(path, "CPS signaturePacket must contain at least one tag"));
    }

    Ok(WireguardSignaturePacketPlan {
        tokens: tokens.into_boxed_slice(),
        wire_len,
    })
}

fn parse_host_cidr(text: &str, path: &str) -> Result<(IpAddr, u8), ConfigError> {
    let (ip_str, mask_str) = text
        .split_once('/')
        .ok_or_else(|| invalid(path, "expected CIDR string with /prefix"))?;
    let ip = ip_str
        .parse::<IpAddr>()
        .map_err(|_| invalid(path, "invalid IP in CIDR"))?;
    if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(invalid(path, "IPv4-mapped IPv6 CIDR is disallowed"));
    }
    let ip = ip.to_canonical();
    let prefix = mask_str
        .parse::<u8>()
        .map_err(|_| invalid(path, "invalid CIDR prefix length"))?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(invalid(path, "CIDR prefix exceeds address family width"));
            }
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                return Err(invalid(
                    path,
                    "WireGuard settings.address IPv4 must be a unicast address",
                ));
            }
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(invalid(path, "CIDR prefix exceeds address family width"));
            }
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return Err(invalid(
                    path,
                    "WireGuard settings.address IPv6 must be a unicast address",
                ));
            }
        }
    }
    Ok((ip, prefix))
}

#[cfg(test)]
#[path = "../unit_tests/native_wireguard_tests.rs"]
mod tests;

