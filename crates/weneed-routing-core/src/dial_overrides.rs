// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dial override and host network type contracts shared across DNS, routing, and runtime layers.

use std::net::IpAddr;

/// Logical host network interface class used by `networkType`, `networkInterfaceAddress`,
/// and `dial.networkSelection` / `route.rules[].action.networkSelection`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum HostNetworkType {
    /// IEEE 802.11 / Wi-Fi interface.
    Wifi,
    /// Mobile cellular WWAN interface.
    Cellular,
    /// Wired Ethernet / LAN interface.
    Ethernet,
    /// Virtual, PPP, USB tether, or unclassified physical interface.
    #[default]
    Other,
}

impl HostNetworkType {
    /// Parses the canonical lowercase configuration string into a [`HostNetworkType`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "wifi" => Some(Self::Wifi),
            "cellular" => Some(Self::Cellular),
            "ethernet" => Some(Self::Ethernet),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    /// Returns the canonical lowercase configuration string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::Ethernet => "ethernet",
            Self::Other => "other",
        }
    }
}

/// Inclusive closed integer range `[min, max]` for random sampling or bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct InclusiveRangeU64 {
    /// Inclusive lower bound.
    pub min: u64,
    /// Inclusive upper bound.
    pub max: u64,
}

impl InclusiveRangeU64 {
    /// Constructs a validated closed `[min, max]` range.
    ///
    /// # Errors
    /// Returns an error description if `min > max`.
    pub const fn new(min: u64, max: u64) -> Result<Self, &'static str> {
        if min > max {
            return Err("range min must be <= max");
        }
        Ok(Self { min, max })
    }

    /// Constructs a fixed zero-width closed range `[value, value]`.
    #[must_use]
    pub const fn fixed(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// Samples uniformly from `[min, max]` using the provided 64-bit entropy source.
    #[must_use]
    pub fn sample_with(self, random_u64: impl FnOnce() -> u64) -> u64 {
        if self.min >= self.max {
            return self.min;
        }
        let span = self.max - self.min;
        if let Some(count) = span.checked_add(1) {
            self.min.saturating_add(random_u64() % count)
        } else {
            random_u64()
        }
    }
}

/// Inclusive closed byte range `[min, max]` (`0..=255`) for `udpNoise` random bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct InclusiveRangeU8 {
    /// Inclusive lower byte bound.
    pub min: u8,
    /// Inclusive upper byte bound.
    pub max: u8,
}

impl InclusiveRangeU8 {
    /// Full `[0, 255]` uniform byte range.
    pub const FULL: Self = Self { min: 0, max: 255 };

    /// Constructs a validated closed byte range `[min, max]`.
    ///
    /// # Errors
    /// Returns an error description if `min > max`.
    pub const fn new(min: u8, max: u8) -> Result<Self, &'static str> {
        if min > max {
            return Err("byteRange min must be <= max");
        }
        Ok(Self { min, max })
    }

    /// Maps an arbitrary `u8` entropy value into `[min, max]` inclusive.
    #[must_use]
    pub const fn map_byte(self, raw: u8) -> u8 {
        if self.min >= self.max {
            return self.min;
        }
        let span = (self.max - self.min) as u16 + 1;
        let offset = ((raw as u16 * span) >> 8) as u8;
        self.min + offset
    }
}

/// Active mode and parameters for `tcpFragment`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TcpFragmentMode {
    /// Split TLS `ClientHello` SNI extension across TCP segments and/or TLS records.
    TlsSni {
        /// Split the SNI slice across TCP segments (waiting for kernel ACK or fallback).
        split_packet: bool,
        /// Split the TLS plaintext record containing the SNI into multiple TLS records.
        split_record: bool,
        /// Fallback wait in milliseconds when TCP ACK info is unavailable or suspiciously fast.
        ack_fallback_ms: u64,
    },
    /// Blindly fragment a TLS `ClientHello` across valid TLS records / segments.
    TlsHello {
        /// Sequence of closed fragment byte-length intervals (last entry repeats).
        length_sequence_bytes: Box<[InclusiveRangeU64]>,
        /// Sequence of closed inter-fragment delay intervals in ms (last entry repeats).
        interval_sequence_ms: Box<[InclusiveRangeU64]>,
        /// Maximum number of splits (`0` = unlimited).
        max_splits: InclusiveRangeU64,
    },
    /// Generic TCP stream chunk fragmentation across selected 1-based write packets.
    TcpSegment {
        /// 1-based closed interval of application writes to fragment (default `[1, 1]`).
        packets: InclusiveRangeU64,
        /// Sequence of closed fragment byte-length intervals (last entry repeats).
        length_sequence_bytes: Box<[InclusiveRangeU64]>,
        /// Sequence of closed inter-fragment delay intervals in ms (last entry repeats).
        interval_sequence_ms: Box<[InclusiveRangeU64]>,
        /// Maximum number of splits per packet (`0` = unlimited).
        max_splits: InclusiveRangeU64,
    },
}

/// Resolved `tcpFragment` override block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpFragmentPlan {
    /// Explicit enable/disable switch (`false` suppresses inherited/prior `setOptions`).
    pub enabled: bool,
    /// Fragmentation mode and mode-specific parameters.
    pub mode: TcpFragmentMode,
}

impl TcpFragmentPlan {
    /// Creates an explicit opt-out plan (`enabled: false`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            mode: TcpFragmentMode::TlsSni {
                split_packet: true,
                split_record: false,
                ack_fallback_ms: 500,
            },
        }
    }
}

/// Decoy packet corruption technique for raw-socket `tlsSpoof`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum TlsSpoofMethod {
    /// Corrupt TCP sequence number outside remote receive window.
    #[default]
    WrongSequence,
    /// Corrupt TCP checksum so remote TCP stack drops the decoy packet.
    WrongChecksum,
    /// Set invalid TCP acknowledgment number.
    WrongAck,
    /// Attach invalid TCP MD5 signature option (`Kind=19`).
    WrongMd5,
    /// Inject stale TCP timestamp option (`Kind=8`) to trigger PAWS drop.
    WrongTimestamp,
}

impl TlsSpoofMethod {
    /// Parses the canonical `tlsSpoof.method` string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "wrongSequence" => Some(Self::WrongSequence),
            "wrongChecksum" => Some(Self::WrongChecksum),
            "wrongAck" => Some(Self::WrongAck),
            "wrongMd5" => Some(Self::WrongMd5),
            "wrongTimestamp" => Some(Self::WrongTimestamp),
            _ => None,
        }
    }

    /// Returns the canonical `tlsSpoof.method` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WrongSequence => "wrongSequence",
            Self::WrongChecksum => "wrongChecksum",
            Self::WrongAck => "wrongAck",
            Self::WrongMd5 => "wrongMd5",
            Self::WrongTimestamp => "wrongTimestamp",
        }
    }
}

/// Resolved `tlsSpoof` override block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsSpoofPlan {
    /// Explicit enable/disable switch (`false` suppresses inherited/prior `setOptions`).
    pub enabled: bool,
    /// Decoy SNI server name used in forged `ClientHello` packets when enabled.
    pub server_name: Option<Box<str>>,
    /// Decoy TCP corruption method.
    pub method: TlsSpoofMethod,
}

impl TlsSpoofPlan {
    /// Creates an explicit opt-out plan (`enabled: false`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            server_name: None,
            method: TlsSpoofMethod::WrongSequence,
        }
    }
}

/// Address-family applicability filter for each `udpNoise.packets[]` entry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum UdpNoiseApplyTo {
    /// Apply on both IPv4 and IPv6 sockets.
    #[default]
    Both,
    /// Apply only when peer/socket address is IPv4.
    Ipv4,
    /// Apply only when peer/socket address is IPv6.
    Ipv6,
}

impl UdpNoiseApplyTo {
    /// Parses `udpNoise.packets[].applyTo`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "both" => Some(Self::Both),
            "ipv4" => Some(Self::Ipv4),
            "ipv6" => Some(Self::Ipv6),
            _ => None,
        }
    }

    /// Returns whether this rule applies to `peer_ip`.
    #[must_use]
    pub const fn matches_ip(self, peer_ip: IpAddr) -> bool {
        match self {
            Self::Both => true,
            Self::Ipv4 => peer_ip.is_ipv4(),
            Self::Ipv6 => peer_ip.is_ipv6(),
        }
    }
}

/// Payload generator/literal for a single `udpNoise` packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpNoisePayloadKind {
    /// Generate random bytes of length `length` within `byte_range`.
    Random {
        /// Closed payload byte length range (must have `min >= 1`).
        length: InclusiveRangeU64,
        /// Closed byte value range `0..=255`.
        byte_range: InclusiveRangeU8,
    },
    /// Send fixed pre-decoded bytes (`string`, `base64`, or `hex`).
    Bytes(Box<[u8]>),
}

/// Single `udpNoise.packets[]` entry plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpNoisePacketPlan {
    /// Payload specification.
    pub kind: UdpNoisePayloadKind,
    /// Post-send delay range in milliseconds (`0` for no sleep).
    pub delay_ms: InclusiveRangeU64,
    /// Target address family filter.
    pub apply_to: UdpNoiseApplyTo,
}

/// Resolved `udpNoise` override block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpNoisePlan {
    /// Explicit enable/disable switch (`false` suppresses inherited/prior `setOptions`).
    pub enabled: bool,
    /// Idle duration in seconds before re-sending noise packets (`0` = session start only).
    pub reset_secs: InclusiveRangeU64,
    /// Ordered sequence of noise packets to transmit.
    pub packets: Box<[UdpNoisePacketPlan]>,
}

impl UdpNoisePlan {
    /// Creates an explicit opt-out plan (`enabled: false`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            reset_secs: InclusiveRangeU64::fixed(0),
            packets: Box::new([]),
        }
    }
}

/// Multi-interface selection mode for `networkSelection.strategy`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NetworkSelectionStrategy {
    /// Try preferred network types sequentially in declared order.
    #[default]
    Default,
    /// Race across available candidate network interfaces concurrently.
    Hybrid,
    /// Try preferred types first, then fail over after `fallback_delay_ms`.
    Fallback,
}

impl NetworkSelectionStrategy {
    /// Parses `networkSelection.strategy`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "hybrid" => Some(Self::Hybrid),
            "fallback" => Some(Self::Fallback),
            _ => None,
        }
    }

    /// Returns the canonical string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Hybrid => "hybrid",
            Self::Fallback => "fallback",
        }
    }
}

/// Resolved `networkSelection` override block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkSelectionPlan {
    /// Selection / failover strategy.
    pub strategy: NetworkSelectionStrategy,
    /// Ordered preferred interface types (`None` = strategy default).
    pub types: Option<Box<[HostNetworkType]>>,
    /// Ordered fallback interface types for `Fallback` (`None` = remaining available physical types).
    pub fallback_types: Option<Box<[HostNetworkType]>>,
    /// Delay in milliseconds before racing fallback interfaces (only used for `Fallback`).
    pub fallback_delay_ms: u64,
}

impl Default for NetworkSelectionPlan {
    fn default() -> Self {
        Self {
            strategy: NetworkSelectionStrategy::Default,
            types: None,
            fallback_types: None,
            fallback_delay_ms: 300,
        }
    }
}
