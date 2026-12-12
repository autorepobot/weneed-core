// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `WireGuard` endpoint `dial` plan types, field presence flags, `networkSelection`, and `udpNoise`.

use std::collections::HashSet;
use std::net::SocketAddr;

use base64ct::{Base64, Encoding};
use serde_json::Value;
use weneed_routing_core::{
    DnsResolverId, Network, NetworkSelectionPlan, NetworkSelectionStrategy,
    UdpNoiseApplyTo as CoreUdpNoiseApplyTo, UdpNoisePayloadKind as CoreUdpNoisePayloadKind,
    UdpNoisePlan,
};

use super::{WireguardInclusiveRange, WireguardSettingsPlan, parse_positive_u64_range_obj};
use super::super::dns::{NativeBindSourceMode, NativeDnsIpStrategy};
use super::super::{
    integer, invalid, missing, optional_bool, optional_string, required, required_string,
    take_array, take_object, wrong_type,
};
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum WireguardBindSourceMode {
    #[default]
    None,
    InboundLocal,
    InboundClient,
}

impl WireguardBindSourceMode {
    const fn as_code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::InboundLocal => 1,
            Self::InboundClient => 2,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct WireguardNetworkSelectionPlan {
    strategy: Box<str>,
    types: Box<[Box<str>]>,
    fallback_types: Box<[Box<str>]>,
    fallback_delay_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpNoiseApplyTo {
    Both,
    Ipv4,
    Ipv6,
}

impl UdpNoiseApplyTo {
    const fn as_code(self) -> u8 {
        match self {
            Self::Both => 0,
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum UdpNoisePayload {
    Random {
        len: WireguardInclusiveRange,
        byte_range: (u8, u8),
    },
    Static(Box<[u8]>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct UdpNoisePacketPlan {
    payload: UdpNoisePayload,
    delay_ms: WireguardInclusiveRange,
    apply_to: UdpNoiseApplyTo,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct WireguardUdpNoisePlan {
    enabled: bool,
    reset_secs: WireguardInclusiveRange,
    packets: Box<[UdpNoisePacketPlan]>,
}

/// Validated `dial` subset plan for `endpoints[type = "wireguard"]`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeWireguardDialPlan {
    pub domain_resolver: Option<DnsResolverId>,
    pub ip_strategy: Option<NativeDnsIpStrategy>,
    pub bind_sources: DirectDialSources,
    pub connect_timeout_secs: Option<u64>,
    pub options: OutboundDialOptions,
    pub reuse_addr: Option<bool>,
    pub override_android_vpn: Option<bool>,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    pub(super) bind_source_mode: WireguardBindSourceMode,
    pub(super) network_selection: Option<WireguardNetworkSelectionPlan>,
    pub(super) udp_fragment: Option<bool>,
    pub(super) udp_noise: Option<WireguardUdpNoisePlan>,
}

impl NativeWireguardDialPlan {
    /// Configured `dial.udpFragment` value (`None` = omitted, default `true`).
    #[must_use]
    pub const fn udp_fragment(&self) -> Option<bool> {
        self.udp_fragment
    }

    /// Configured `dial.bindSourceMode` (`0` = none, `1` = `inboundLocal`, `2` = `inboundClient`).
    #[must_use]
    pub const fn bind_source_mode_code(&self) -> u8 {
        self.bind_source_mode.as_code()
    }

    /// Configured `dial.networkSelection` tuple:
    /// `(strategy, types, fallback_types, fallback_delay_ms)`.
    #[must_use]
    pub fn network_selection_spec(&self) -> Option<WireguardNetworkSelectionSpec<'_>> {
        self.network_selection.as_ref().map(|ns| {
            (
                ns.strategy.as_ref(),
                ns.types.as_ref(),
                ns.fallback_types.as_ref(),
                ns.fallback_delay_ms,
            )
        })
    }

    /// Whether `dial.udpNoise.enabled` is active.
    #[must_use]
    pub fn udp_noise_enabled(&self) -> bool {
        self.udp_noise.as_ref().is_some_and(|n| n.enabled)
    }

    /// Inclusive `resetSecs` range (`(0, 0)` when omitted/disabled).
    #[must_use]
    pub fn udp_noise_reset_secs_range(&self) -> (u64, u64) {
        self.udp_noise
            .as_ref()
            .filter(|n| n.enabled)
            .map_or((0, 0), |n| (n.reset_secs.min, n.reset_secs.max))
    }

    /// Raw UDP noise packet descriptors:
    /// `(static_payload_or_none_if_random, (len_min, len_max), (byte_min, byte_max), (delay_min_ms, delay_max_ms), apply_to_code)`
    /// where `apply_to_code` is `0` (`both`), `1` (`ipv4`), or `2` (`ipv6`).
    #[must_use]
    #[allow(clippy::type_complexity, reason = "keeps NativeWireguardDialPlan FFI/boundary primitive without exporting helper types in lib.rs")]
    pub fn udp_noise_packet_specs(
        &self,
    ) -> Vec<(Option<&[u8]>, (u64, u64), (u8, u8), (u64, u64), u8)> {
        let Some(noise) = self.udp_noise.as_ref().filter(|n| n.enabled) else {
            return Vec::new();
        };
        noise
            .packets
            .iter()
            .map(|p| match &p.payload {
                UdpNoisePayload::Random { len, byte_range } => (
                    None,
                    (len.min, len.max),
                    *byte_range,
                    (p.delay_ms.min, p.delay_ms.max),
                    p.apply_to.as_code(),
                ),
                UdpNoisePayload::Static(bytes) => (
                    Some(bytes.as_ref()),
                    (0, 0),
                    (0, 255),
                    (p.delay_ms.min, p.delay_ms.max),
                    p.apply_to.as_code(),
                ),
            })
            .collect()
    }
}

/// Tuple view of a `WireGuard` endpoint's `dial.networkSelection` policy.
pub type WireguardNetworkSelectionSpec<'a> = (&'a str, &'a [Box<str>], &'a [Box<str>], u64);


#[derive(Clone, Copy, Default)]
pub(in crate::native) struct DialFieldPresence(u32);

impl DialFieldPresence {
    pub(in crate::native) const MARK: u32 = 1 << 0;
    pub(in crate::native) const TABLE: u32 = 1 << 1;
    pub(in crate::native) const AUTO_DETECT: u32 = 1 << 2;
    pub(in crate::native) const PROTECT: u32 = 1 << 3;
    pub(in crate::native) const OVERRIDE_ANDROID: u32 = 1 << 4;
    pub(in crate::native) const DETOUR: u32 = 1 << 5;
    pub(in crate::native) const BIND_V4: u32 = 1 << 6;
    pub(in crate::native) const BIND_V6: u32 = 1 << 7;
    pub(in crate::native) const BIND_SOURCE_MODE: u32 = 1 << 8;
    pub(in crate::native) const BIND_ADDRESS_NO_PORT: u32 = 1 << 9;
    pub(in crate::native) const REUSE_ADDR: u32 = 1 << 10;
    pub(in crate::native) const UDP_FRAGMENT: u32 = 1 << 11;
    pub(in crate::native) const TCP_NO_DELAY: u32 = 1 << 12;
    pub(in crate::native) const TCP_KEEP_ALIVE: u32 = 1 << 13;
    pub(in crate::native) const TCP_FAST_OPEN: u32 = 1 << 14;
    pub(in crate::native) const TCP_MULTI_PATH: u32 = 1 << 15;
    pub(in crate::native) const TCP_CONGESTION: u32 = 1 << 16;
    pub(in crate::native) const TCP_USER_TIMEOUT: u32 = 1 << 17;
    pub(in crate::native) const TCP_WINDOW_CLAMP: u32 = 1 << 18;
    pub(in crate::native) const TCP_MAX_SEG: u32 = 1 << 19;
    pub(in crate::native) const RX_BUFFER: u32 = 1 << 20;
    pub(in crate::native) const TX_BUFFER: u32 = 1 << 21;
    pub(in crate::native) const IP_STRATEGY: u32 = 1 << 22;
    pub(in crate::native) const HAPPY_EYEBALLS: u32 = 1 << 23;
    pub(in crate::native) const NETWORK_SELECTION: u32 = 1 << 24;
    pub(in crate::native) const TCP_FRAGMENT: u32 = 1 << 25;
    pub(in crate::native) const UDP_NOISE: u32 = 1 << 26;
    pub(in crate::native) const TLS_SPOOF: u32 = 1 << 27;

    const NON_UNIX_MASK: u32 = Self::DETOUR
        | Self::AUTO_DETECT
        | Self::OVERRIDE_ANDROID
        | Self::MARK
        | Self::TABLE
        | Self::PROTECT
        | Self::BIND_V4
        | Self::BIND_V6
        | Self::BIND_SOURCE_MODE
        | Self::BIND_ADDRESS_NO_PORT
        | Self::REUSE_ADDR
        | Self::UDP_FRAGMENT
        | Self::TCP_NO_DELAY
        | Self::TCP_KEEP_ALIVE
        | Self::TCP_FAST_OPEN
        | Self::TCP_MULTI_PATH
        | Self::TCP_CONGESTION
        | Self::TCP_USER_TIMEOUT
        | Self::TCP_WINDOW_CLAMP
        | Self::TCP_MAX_SEG
        | Self::IP_STRATEGY
        | Self::HAPPY_EYEBALLS
        | Self::NETWORK_SELECTION
        | Self::TCP_FRAGMENT
        | Self::UDP_NOISE
        | Self::TLS_SPOOF;

    const PHYSICAL_MASK: u32 = Self::MARK
        | Self::TABLE
        | Self::AUTO_DETECT
        | Self::PROTECT
        | Self::OVERRIDE_ANDROID
        | Self::BIND_V4
        | Self::BIND_V6
        | Self::BIND_SOURCE_MODE
        | Self::BIND_ADDRESS_NO_PORT
        | Self::REUSE_ADDR
        | Self::UDP_FRAGMENT
        | Self::TCP_NO_DELAY
        | Self::TCP_KEEP_ALIVE
        | Self::TCP_FAST_OPEN
        | Self::TCP_MULTI_PATH
        | Self::TCP_CONGESTION
        | Self::TCP_USER_TIMEOUT
        | Self::TCP_WINDOW_CLAMP
        | Self::TCP_MAX_SEG
        | Self::RX_BUFFER
        | Self::TX_BUFFER
        | Self::NETWORK_SELECTION
        | Self::TCP_FRAGMENT
        | Self::UDP_NOISE
        | Self::TLS_SPOOF;

    pub(in crate::native) fn from_json(dial: &JsonObject, allow_detour: bool) -> Self {
        let mut s = Self::default();
        s.set(Self::MARK, dial.get_exact("routingMark").is_some());
        s.set(Self::TABLE, dial.get_exact("routingTable").is_some());
        s.set(
            Self::AUTO_DETECT,
            dial.get_exact("autoDetectInterface").is_some(),
        );
        s.set(Self::PROTECT, dial.get_exact("protectPath").is_some());
        s.set(
            Self::OVERRIDE_ANDROID,
            dial.get_exact("overrideAndroidVpn").is_some(),
        );
        s.set(
            Self::DETOUR,
            allow_detour && dial.get_exact("detour").is_some(),
        );
        s.set(Self::BIND_V4, dial.get_exact("bindAddress4").is_some());
        s.set(Self::BIND_V6, dial.get_exact("bindAddress6").is_some());
        s.set(
            Self::BIND_SOURCE_MODE,
            dial.get_exact("bindSourceMode").is_some(),
        );
        s.set(
            Self::BIND_ADDRESS_NO_PORT,
            dial.get_exact("bindAddressNoPort").is_some(),
        );
        s.set(Self::REUSE_ADDR, dial.get_exact("reuseAddr").is_some());
        s.set(Self::UDP_FRAGMENT, dial.get_exact("udpFragment").is_some());
        s.set(Self::TCP_NO_DELAY, dial.get_exact("tcpNoDelay").is_some());
        s.set(
            Self::TCP_KEEP_ALIVE,
            dial.get_exact("tcpKeepAlive").is_some(),
        );
        s.set(Self::TCP_FAST_OPEN, dial.get_exact("tcpFastOpen").is_some());
        s.set(
            Self::TCP_MULTI_PATH,
            dial.get_exact("tcpMultiPath").is_some(),
        );
        s.set(
            Self::TCP_CONGESTION,
            dial.get_exact("tcpCongestion").is_some(),
        );
        s.set(
            Self::TCP_USER_TIMEOUT,
            dial.get_exact("tcpUserTimeoutMs").is_some(),
        );
        s.set(
            Self::TCP_WINDOW_CLAMP,
            dial.get_exact("tcpWindowClamp").is_some(),
        );
        s.set(Self::TCP_MAX_SEG, dial.get_exact("tcpMaxSeg").is_some());
        s.set(Self::RX_BUFFER, dial.get_exact("rxBufferBytes").is_some());
        s.set(Self::TX_BUFFER, dial.get_exact("txBufferBytes").is_some());
        s.set(Self::IP_STRATEGY, dial.get_exact("ipStrategy").is_some());
        s.set(
            Self::HAPPY_EYEBALLS,
            dial.get_exact("happyEyeballs").is_some(),
        );
        s.set(
            Self::NETWORK_SELECTION,
            dial.get_exact("networkSelection").is_some(),
        );
        s.set(Self::TCP_FRAGMENT, dial.get_exact("tcpFragment").is_some());
        s.set(Self::UDP_NOISE, dial.get_exact("udpNoise").is_some());
        s.set(Self::TLS_SPOOF, dial.get_exact("tlsSpoof").is_some());
        s
    }

    pub(in crate::native) const fn has(self, bit: u32) -> bool {
        (self.0 & bit) != 0
    }

    pub(in crate::native) const fn set(&mut self, bit: u32, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }

    pub(in crate::native) const fn any_non_unix(self) -> bool {
        (self.0 & Self::NON_UNIX_MASK) != 0
    }

    pub(in crate::native) const fn any_physical(self) -> bool {
        (self.0 & Self::PHYSICAL_MASK) != 0
    }
}

pub(super) fn convert_bind_source_mode(mode: NativeBindSourceMode) -> WireguardBindSourceMode {
    match mode {
        NativeBindSourceMode::None => WireguardBindSourceMode::None,
        NativeBindSourceMode::InboundLocal => WireguardBindSourceMode::InboundLocal,
        NativeBindSourceMode::InboundClient => WireguardBindSourceMode::InboundClient,
    }
}

pub(super) fn convert_network_selection(ns: &NetworkSelectionPlan) -> WireguardNetworkSelectionPlan {
    WireguardNetworkSelectionPlan {
        strategy: ns.strategy.as_str().into(),
        types: ns
            .types
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|t| t.as_str().into())
            .collect(),
        fallback_types: ns
            .fallback_types
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|t| t.as_str().into())
            .collect(),
        fallback_delay_ms: match ns.strategy {
            NetworkSelectionStrategy::Fallback => ns.fallback_delay_ms,
            _ => 300,
        },
    }
}

pub(super) fn convert_udp_noise(noise: &UdpNoisePlan) -> WireguardUdpNoisePlan {
    WireguardUdpNoisePlan {
        enabled: noise.enabled,
        reset_secs: WireguardInclusiveRange::range(noise.reset_secs.min, noise.reset_secs.max),
        packets: noise
            .packets
            .iter()
            .map(|p| UdpNoisePacketPlan {
                payload: match &p.kind {
                    CoreUdpNoisePayloadKind::Random { length, byte_range } => {
                        UdpNoisePayload::Random {
                            len: WireguardInclusiveRange::range(length.min, length.max),
                            byte_range: (byte_range.min, byte_range.max),
                        }
                    }
                    CoreUdpNoisePayloadKind::Bytes(bytes) => UdpNoisePayload::Static(bytes.clone()),
                },
                delay_ms: WireguardInclusiveRange::range(p.delay_ms.min, p.delay_ms.max),
                apply_to: match p.apply_to {
                    CoreUdpNoiseApplyTo::Both => UdpNoiseApplyTo::Both,
                    CoreUdpNoiseApplyTo::Ipv4 => UdpNoiseApplyTo::Ipv4,
                    CoreUdpNoiseApplyTo::Ipv6 => UdpNoiseApplyTo::Ipv6,
                },
            })
            .collect(),
    }
}

pub(super) fn check_and_register_endpoint_listeners(
    settings: &WireguardSettingsPlan,
    netns: Option<&str>,
    listeners: &mut Vec<super::super::PhysicalListenerEntry>,
    endpoint_path: &str,
) -> Result<(), ConfigError> {
    let listen_path = format!("{endpoint_path}.settings.listen");
    let netns_box: Option<Box<str>> = netns.map(Into::into);
    for (idx, lp) in settings.listen.iter().enumerate() {
        let item_path = if settings.listen.len() == 1 {
            listen_path.clone()
        } else {
            format!("{listen_path}[{idx}]")
        };
        let candidate = super::super::PhysicalListenerEntry {
            network: Network::Udp,
            netns: netns_box.clone(),
            address: SocketAddr::new(lp.address, lp.port),
            dual_stack: lp.dual_stack,
        };
        for existing in &*listeners {
            if existing.collides_with(&candidate) {
                let msg = if existing.address == candidate.address
                    && existing.dual_stack == candidate.dual_stack
                {
                    "duplicate physical UDP listener address across inbound/endpoints"
                } else {
                    "overlapping physical UDP listener address across inbound/endpoints"
                };
                return Err(invalid(&item_path, msg));
            }
        }
        listeners.push(candidate);
    }
    Ok(())
}

pub(super) fn reject_wireguard_tcp_dial_fields(dial: &JsonObject) -> Result<(), ConfigError> {
    for tcp_field in [
        "tcpFastOpen",
        "tcpNoDelay",
        "tcpKeepAlive",
        "tcpMultiPath",
        "tcpCongestion",
        "tcpUserTimeoutMs",
        "tcpWindowClamp",
        "tcpMaxSeg",
        "tcpFragment",
        "tlsSpoof",
    ] {
        if dial.get_exact(tcp_field).is_some() {
            return Err(invalid(
                dial.field_path(tcp_field),
                "TCP-only dial fields are disallowed on pure-UDP WireGuard endpoints",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_dial_detour_physical_conflicts(dial: &JsonObject) -> Result<(), ConfigError> {
    for physical_field in [
        "autoDetectInterface",
        "bindInterface",
        "networkSelection",
        "bindAddress4",
        "bindAddress6",
        "bindSourceMode",
        "routingMark",
        "routingTable",
        "reuseAddr",
        "netns",
        "protectPath",
        "udpFragment",
        "rxBufferBytes",
        "txBufferBytes",
        "udpNoise",
        "overrideAndroidVpn",
    ] {
        if dial.get_exact(physical_field).is_some() {
            return Err(invalid(
                dial.field_path(physical_field),
                "physical socket dial option is mutually exclusive with dial.detour",
            ));
        }
    }
    Ok(())
}

fn parse_network_type_array(
    obj: &mut JsonObject,
    field: &str,
) -> Result<Option<Box<[Box<str>]>>, ConfigError> {
    let Some(raw) = obj.take_exact(field) else {
        return Ok(None);
    };
    let path = obj.field_path(field);
    let Value::Array(items) = raw else {
        return Err(wrong_type(path, "array"));
    };
    if items.is_empty() {
        return Err(invalid(&path, "networkSelection type array cannot be empty"));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for (idx, val) in items.into_iter().enumerate() {
        let ep = format!("{path}[{idx}]");
        let s = val.as_str().ok_or_else(|| wrong_type(ep.clone(), "string"))?;
        if !matches!(s, "wifi" | "cellular" | "ethernet" | "other") {
            return Err(invalid(
                &ep,
                "networkSelection type must be \"wifi\", \"cellular\", \"ethernet\", or \"other\"",
            ));
        }
        if !seen.insert(s.to_owned()) {
            return Err(invalid(&ep, "duplicate entry in networkSelection type array"));
        }
        out.push(s.to_owned().into_boxed_str());
    }
    Ok(Some(out.into_boxed_slice()))
}

#[derive(Clone, Copy, Default)]
pub(super) struct WireguardDialExtFlags(u8);

impl WireguardDialExtFlags {
    pub(super) const HAS_DETOUR: u8 = 1 << 0;
    pub(super) const HAS_BIND_INTERFACE: u8 = 1 << 1;
    pub(super) const HAS_BIND_ADDRESS: u8 = 1 << 2;
    pub(super) const HAS_NETNS: u8 = 1 << 3;
    pub(super) const HAS_ROUTING_TABLE: u8 = 1 << 4;
    const BIND_SOURCE_MODE_EXPLICIT: u8 = 1 << 5;

    pub(super) const fn with(mut self, bit: u8, enabled: bool) -> Self {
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

#[derive(Clone, Copy)]
pub(super) struct WireguardDialExtContext {
    pub(super) flags: WireguardDialExtFlags,
    pub(super) auto_detect_interface: Option<bool>,
}

fn parse_network_selection(
    dial: &mut JsonObject,
    ctx: WireguardDialExtContext,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<WireguardNetworkSelectionPlan>, ConfigError> {
    let ns_path = dial.field_path("networkSelection");
    let Some(raw) = dial.take_exact("networkSelection") else {
        return Ok(None);
    };
    let mut obj = match raw {
        Value::Object(map) => JsonObject::from_value(Value::Object(map), ns_path.clone())?,
        _ => return Err(wrong_type(&ns_path, "object")),
    };

    let strategy_path = obj.field_path("strategy");
    let strategy: Box<str> = match optional_string(&mut obj, "strategy")?.as_deref() {
        None | Some("default") => Box::from("default"),
        Some("hybrid") => Box::from("hybrid"),
        Some("fallback") => Box::from("fallback"),
        Some(_) => {
            return Err(invalid(
                &strategy_path,
                "networkSelection.strategy must be \"default\", \"hybrid\", or \"fallback\"",
            ));
        }
    };

    let types = parse_network_type_array(&mut obj, "types")?.unwrap_or_else(|| Box::new([]));
    let fb_types_path = obj.field_path("fallbackTypes");
    let fallback_types = parse_network_type_array(&mut obj, "fallbackTypes")?;
    if fallback_types.is_some() && strategy.as_ref() != "fallback" {
        return Err(invalid(
            &fb_types_path,
            "networkSelection.fallbackTypes is only supported when strategy is \"fallback\"",
        ));
    }
    let fallback_types = fallback_types.unwrap_or_else(|| Box::new([]));
    if !types.is_empty() && fallback_types.iter().any(|ft| types.contains(ft)) {
        warnings.push(ConfigWarning {
            path: fb_types_path,
            message: "networkSelection.fallbackTypes intersects types".into(),
        });
    }

    let delay_path = obj.field_path("fallbackDelayMs");
    let mut fallback_delay_ms = 300u64;
    if let Some(val) = obj.take_exact("fallbackDelayMs") {
        let ms = integer(&delay_path, &val)?;
        if ms == 0 {
            return Err(invalid(
                &delay_path,
                "networkSelection.fallbackDelayMs must be positive",
            ));
        }
        if strategy.as_ref() == "fallback" {
            fallback_delay_ms = ms;
        } else {
            warnings.push(ConfigWarning {
                path: delay_path,
                message: "networkSelection.fallbackDelayMs is ignored unless strategy is \"fallback\"".into(),
            });
        }
    }
    obj.finish()?;

    if ctx.flags.has(WireguardDialExtFlags::HAS_BIND_INTERFACE)
        || ctx.flags.has(WireguardDialExtFlags::HAS_BIND_ADDRESS)
        || ctx.flags.has(WireguardDialExtFlags::HAS_NETNS)
        || ctx
            .flags
            .has(WireguardDialExtFlags::BIND_SOURCE_MODE_EXPLICIT)
        || ctx.auto_detect_interface == Some(true)
        || (ctx.flags.has(WireguardDialExtFlags::HAS_ROUTING_TABLE)
            && (strategy.as_ref() != "default" || !types.is_empty()))
    {
        return Err(invalid(
            &ns_path,
            "dial.networkSelection is mutually exclusive with bindInterface, bindAddress4/6, bindSourceMode, netns, autoDetectInterface: true, and routingTable",
        ));
    }

    Ok(Some(WireguardNetworkSelectionPlan {
        strategy,
        types,
        fallback_types,
        fallback_delay_ms,
    }))
}

fn parse_u64_or_range_field(
    val: Value,
    path: &str,
    min_allowed: u64,
    max_allowed: u64,
    field_name: &str,
) -> Result<WireguardInclusiveRange, ConfigError> {
    match val {
        Value::Object(map) => {
            let obj = JsonObject::from_value(Value::Object(map), path.to_owned())?;
            parse_positive_u64_range_obj(obj, min_allowed, max_allowed, field_name)
        }
        other => {
            let n = integer(path, &other)?;
            if n < min_allowed || n > max_allowed {
                return Err(invalid(
                    path,
                    "range scalar value is outside allowed bounds",
                ));
            }
            Ok(WireguardInclusiveRange::single(n))
        }
    }
}

fn decode_hex_bytes(raw: &str, path: &str) -> Result<Box<[u8]>, ConfigError> {
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            path,
            "udpNoise hex payload must contain even-length hexadecimal digits",
        ));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| {
            invalid(
                path,
                "udpNoise hex payload must contain even-length hexadecimal digits",
            )
        })?;
        let b = u8::from_str_radix(s, 16).map_err(|_| {
            invalid(
                path,
                "udpNoise hex payload must contain even-length hexadecimal digits",
            )
        })?;
        bytes.push(b);
    }
    Ok(bytes.into_boxed_slice())
}

fn parse_udp_noise_packet(val: Value, path: &str) -> Result<UdpNoisePacketPlan, ConfigError> {
    let mut obj = JsonObject::from_value(val, path.to_owned())?;
    let kind_path = obj.field_path("type");
    let kind = required_string(&mut obj, "type")?;
    let payload_path = obj.field_path("payload");
    let raw_payload = required(&mut obj, "payload")?;
    let byte_range_path = obj.field_path("byteRange");
    let raw_byte_range = take_object(&mut obj, "byteRange")?;
    if kind != "random" && raw_byte_range.is_some() {
        return Err(invalid(
            &byte_range_path,
            "udpNoise.packets[].byteRange is only supported when type is \"random\"",
        ));
    }

    let payload = match kind.as_str() {
        "random" => {
            let len = parse_u64_or_range_field(raw_payload, &payload_path, 1, 65535, "payload")?;
            let byte_range = if let Some(mut br) = raw_byte_range {
                let min_p = br.field_path("min");
                let min_b = u8::try_from(integer(&min_p, &required(&mut br, "min")?)?)
                    .map_err(|_| invalid(&min_p, "byteRange.min must be in 0..=255"))?;
                let max_p = br.field_path("max");
                let max_b = u8::try_from(integer(&max_p, &required(&mut br, "max")?)?)
                    .map_err(|_| invalid(&max_p, "byteRange.max must be in 0..=255"))?;
                br.finish()?;
                if min_b > max_b {
                    return Err(invalid(&min_p, "byteRange.min cannot exceed byteRange.max"));
                }
                (min_b, max_b)
            } else {
                (0u8, 255u8)
            };
            UdpNoisePayload::Random { len, byte_range }
        }
        "string" => {
            let s = raw_payload
                .as_str()
                .ok_or_else(|| wrong_type(&payload_path, "string"))?;
            if s.len() > 65507 {
                return Err(invalid(&payload_path, "udpNoise string payload exceeds 65507 bytes"));
            }
            UdpNoisePayload::Static(s.as_bytes().to_vec().into_boxed_slice())
        }
        "base64" => {
            let s = raw_payload
                .as_str()
                .ok_or_else(|| wrong_type(&payload_path, "string"))?;
            let bytes = Base64::decode_vec(s)
                .map_err(|_| invalid(&payload_path, "invalid base64 in udpNoise payload"))?;
            if bytes.len() > 65507 {
                return Err(invalid(&payload_path, "udpNoise base64 payload exceeds 65507 bytes"));
            }
            UdpNoisePayload::Static(bytes.into_boxed_slice())
        }
        "hex" => {
            let s = raw_payload
                .as_str()
                .ok_or_else(|| wrong_type(&payload_path, "string"))?;
            let bytes = decode_hex_bytes(s, &payload_path)?;
            if bytes.len() > 65507 {
                return Err(invalid(&payload_path, "udpNoise hex payload exceeds 65507 bytes"));
            }
            UdpNoisePayload::Static(bytes)
        }
        _ => {
            return Err(invalid(
                &kind_path,
                "udpNoise packet type must be \"random\", \"string\", \"base64\", or \"hex\"",
            ));
        }
    };

    let delay_path = obj.field_path("delayMs");
    let delay_ms = match obj.take_exact("delayMs") {
        None => WireguardInclusiveRange::single(0),
        Some(v) => parse_u64_or_range_field(v, &delay_path, 0, u64::MAX, "delayMs")?,
    };
    let apply_path = obj.field_path("applyTo");
    let apply_to = match optional_string(&mut obj, "applyTo")?.as_deref() {
        None | Some("both") => UdpNoiseApplyTo::Both,
        Some("ipv4") => UdpNoiseApplyTo::Ipv4,
        Some("ipv6") => UdpNoiseApplyTo::Ipv6,
        Some(_) => {
            return Err(invalid(
                &apply_path,
                "udpNoise.packets[].applyTo must be \"both\", \"ipv4\", or \"ipv6\"",
            ));
        }
    };
    obj.finish()?;
    Ok(UdpNoisePacketPlan {
        payload,
        delay_ms,
        apply_to,
    })
}

fn parse_udp_noise(
    dial: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<WireguardUdpNoisePlan>, ConfigError> {
    let noise_path = dial.field_path("udpNoise");
    let Some(raw) = dial.take_exact("udpNoise") else {
        return Ok(None);
    };
    let mut obj = match raw {
        Value::Object(map) => JsonObject::from_value(Value::Object(map), noise_path.clone())?,
        _ => return Err(wrong_type(&noise_path, "object")),
    };
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let reset_path = obj.field_path("resetSecs");
    let has_reset = obj.get_exact("resetSecs").is_some();
    let reset_secs = match obj.take_exact("resetSecs") {
        None => WireguardInclusiveRange::single(0),
        Some(v) => parse_u64_or_range_field(v, &reset_path, 0, u64::MAX, "resetSecs")?,
    };
    let packets_path = obj.field_path("packets");
    let has_packets = obj.get_exact("packets").is_some();
    let packets = if has_packets {
        let items = take_array(&mut obj, "packets")?;
        if enabled && items.is_empty() {
            return Err(invalid(
                &packets_path,
                "dial.udpNoise.packets must be non-empty when enabled is true",
            ));
        }
        let mut parsed = Vec::with_capacity(items.len());
        for (idx, val) in items.into_iter().enumerate() {
            parsed.push(parse_udp_noise_packet(val, &format!("{packets_path}[{idx}]"))?);
        }
        parsed.into_boxed_slice()
    } else if enabled {
        return Err(missing(&obj, "packets"));
    } else {
        Box::new([])
    };
    obj.finish()?;

    if !enabled && (has_reset || has_packets) {
        warnings.push(ConfigWarning {
            path: noise_path,
            message: "dial.udpNoise subfields are ignored while enabled is false".into(),
        });
    }
    Ok(Some(WireguardUdpNoisePlan {
        enabled,
        reset_secs,
        packets,
    }))
}

#[allow(
    clippy::type_complexity,
    reason = "parses WireGuard dial extension subfields and mutual exclusions uniformly"
)]
pub(super) fn parse_wireguard_dial_extensions(
    dial: &mut JsonObject,
    ctx: WireguardDialExtContext,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<
    (
        WireguardBindSourceMode,
        Option<WireguardNetworkSelectionPlan>,
        Option<bool>,
        Option<WireguardUdpNoisePlan>,
    ),
    ConfigError,
> {
    let bsm_path = dial.field_path("bindSourceMode");
    let bind_source_mode_explicit = dial.get_exact("bindSourceMode").is_some();
    let bind_source_mode = match optional_string(dial, "bindSourceMode")?.as_deref() {
        None | Some("none") => WireguardBindSourceMode::None,
        Some("inboundLocal") => WireguardBindSourceMode::InboundLocal,
        Some("inboundClient") => WireguardBindSourceMode::InboundClient,
        Some(_) => {
            return Err(invalid(
                &bsm_path,
                "dial.bindSourceMode must be \"none\", \"inboundLocal\", or \"inboundClient\"",
            ));
        }
    };
    if bind_source_mode_explicit
        && (ctx.flags.has(WireguardDialExtFlags::HAS_DETOUR)
            || ctx.flags.has(WireguardDialExtFlags::HAS_BIND_ADDRESS))
    {
        return Err(invalid(
            &bsm_path,
            "dial.bindSourceMode is mutually exclusive with detour and bindAddress4/6",
        ));
    }

    let ns_ctx = WireguardDialExtContext {
        flags: ctx.flags.with(
            WireguardDialExtFlags::BIND_SOURCE_MODE_EXPLICIT,
            bind_source_mode_explicit,
        ),
        auto_detect_interface: ctx.auto_detect_interface,
    };
    let network_selection = parse_network_selection(dial, ns_ctx, warnings)?;

    let udp_fragment = optional_bool(dial, "udpFragment")?;
    let udp_noise = parse_udp_noise(dial, warnings)?;
    Ok((
        bind_source_mode,
        network_selection,
        udp_fragment,
        udp_noise,
    ))
}

