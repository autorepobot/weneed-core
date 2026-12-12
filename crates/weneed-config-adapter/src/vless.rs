// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;

use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::legacy_sha1;
use crate::reality::{decode_base64url, decode_secret_fixed_base64url};
use crate::{ConfigError, ConfigErrorKind, DirectDialSources};

const X25519_KEY_LEN: usize = 32;
const MLKEM768_SEED_LEN: usize = 64;
const MLKEM768_PUBLIC_KEY_LEN: usize = 1_184;
const ENCRYPTION_NAME: &str = "mlkem768x25519plus";

/// IP address or unresolved domain accepted by the public adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AddressPlan {
    Ip(IpAddr),
    Domain(String),
}

impl AddressPlan {
    #[must_use]
    pub fn as_text(&self) -> String {
        match self {
            Self::Ip(address) => address.to_string(),
            Self::Domain(domain) => domain.clone(),
        }
    }
}

/// VLESS flow selected for one account.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VlessFlow {
    #[default]
    None,
    Vision,
    VisionUdp443,
}

/// Public-key masking mode used by the VLESS encryption handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXorMode {
    Native,
    XorPublic,
    Random,
}

/// VLESS encryption handshake reuse mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRoundTrip {
    ZeroRtt,
    OneRtt,
}

/// One validated probability/range triple from VLESS encryption padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessPaddingRange {
    probability_percent: u8,
    from: u32,
    to: u32,
}

impl VlessPaddingRange {
    pub(crate) const fn native(probability_percent: u8, from: u32, to: u32) -> Self {
        Self {
            probability_percent,
            from,
            to,
        }
    }

    #[must_use]
    pub const fn probability_percent(self) -> u8 {
        self.probability_percent
    }

    #[must_use]
    pub const fn from(self) -> u32 {
        self.from
    }

    #[must_use]
    pub const fn to(self) -> u32 {
        self.to
    }
}

/// Validated custom VLESS encryption padding policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessPaddingPlan {
    lengths: Vec<VlessPaddingRange>,
    gaps_millis: Vec<VlessPaddingRange>,
    closed: bool,
}

impl VlessPaddingPlan {
    pub(crate) fn native(
        lengths: Vec<VlessPaddingRange>,
        gaps_millis: Vec<VlessPaddingRange>,
    ) -> Self {
        Self {
            lengths,
            gaps_millis,
            closed: true,
        }
    }

    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    #[must_use]
    pub fn lengths(&self) -> &[VlessPaddingRange] {
        &self.lengths
    }

    #[must_use]
    pub fn gaps_millis(&self) -> &[VlessPaddingRange] {
        &self.gaps_millis
    }
}

/// Client-side public key in a chained ML-KEM/X25519 handshake.
#[derive(Clone, Eq, PartialEq)]
pub enum VlessPublicKey {
    X25519([u8; X25519_KEY_LEN]),
    MlKem768(Box<[u8; MLKEM768_PUBLIC_KEY_LEN]>),
}

impl VlessPublicKey {
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(value) => value,
            Self::MlKem768(value) => value.as_slice(),
        }
    }
}

impl fmt::Debug for VlessPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("VlessPublicKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Server-side secret key seed in a chained ML-KEM/X25519 handshake.
pub enum VlessSecretKey {
    X25519(Zeroizing<[u8; X25519_KEY_LEN]>),
    MlKem768(Zeroizing<[u8; MLKEM768_SEED_LEN]>),
}

impl VlessSecretKey {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(value) => value.as_slice(),
            Self::MlKem768(value) => value.as_slice(),
        }
    }
}

impl fmt::Debug for VlessSecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("VlessSecretKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Validated inbound decryption policy.
pub enum VlessInboundDecryptionPlan {
    None,
    MlKem768X25519Plus {
        xor_mode: VlessXorMode,
        seconds_from: u64,
        seconds_to: Option<u64>,
        closed_ticket_range: bool,
        ticket_limits: Option<VlessTicketLimits>,
        padding: Option<VlessPaddingPlan>,
        secret_keys: Vec<VlessSecretKey>,
    },
}

/// Native ticket and replay capacity limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessTicketLimits {
    pub max_sessions: NonZeroUsize,
    pub max_replays: NonZeroUsize,
    pub max_replays_per_session: NonZeroUsize,
}

impl VlessInboundDecryptionPlan {
    #[must_use]
    pub const fn xor_mode(&self) -> Option<VlessXorMode> {
        match self {
            Self::None => None,
            Self::MlKem768X25519Plus { xor_mode, .. } => Some(*xor_mode),
        }
    }

    #[must_use]
    pub fn secret_keys(&self) -> &[VlessSecretKey] {
        match self {
            Self::None => &[],
            Self::MlKem768X25519Plus { secret_keys, .. } => secret_keys,
        }
    }
}

impl fmt::Debug for VlessInboundDecryptionPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::MlKem768X25519Plus {
                xor_mode,
                seconds_from,
                seconds_to,
                closed_ticket_range,
                ticket_limits,
                padding,
                secret_keys,
            } => formatter
                .debug_struct("MlKem768X25519Plus")
                .field("xor_mode", xor_mode)
                .field("seconds_from", seconds_from)
                .field("seconds_to", seconds_to)
                .field("closed_ticket_range", closed_ticket_range)
                .field("ticket_limits", ticket_limits)
                .field("padding", padding)
                .field("secret_key_count", &secret_keys.len())
                .finish(),
        }
    }
}

/// Validated outbound encryption policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessOutboundEncryptionPlan {
    None,
    MlKem768X25519Plus {
        xor_mode: VlessXorMode,
        round_trip: VlessRoundTrip,
        padding: Option<VlessPaddingPlan>,
        public_keys: Vec<VlessPublicKey>,
    },
}

/// Formats a 16-byte VLESS UUID into canonical 36-char lowercase hyphenated text (`L04-03`).
#[must_use]
pub fn format_canonical_vless_uuid(id: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7],
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    )
}

/// One validated inbound VLESS account.
pub struct VlessInboundUserPlan {
    id: [u8; 16],
    canonical_uuid: Zeroizing<Box<str>>,
    email: String,
    native_name: bool,
    level: u32,
    flow: VlessFlow,
    flow_source_path: String,
    vision_padding: VisionPaddingPlan,
    control: crate::native::NativeAccountControl,
    account_id: Box<str>,
}

impl VlessInboundUserPlan {
    pub(crate) fn native(
        id: [u8; 16],
        name: String,
        flow: VlessFlow,
        flow_source_path: String,
        control: crate::native::NativeAccountControl,
    ) -> Self {
        let account_id = crate::native::vless_account_id(&id);
        let canonical_uuid = Zeroizing::new(format_canonical_vless_uuid(&id).into_boxed_str());
        Self {
            id,
            canonical_uuid,
            email: name,
            native_name: true,
            level: 0,
            flow,
            flow_source_path,
            vision_padding: VisionPaddingPlan::default(),
            control,
            account_id,
        }
    }

    pub(crate) const fn with_vision_padding(mut self, vision_padding: VisionPaddingPlan) -> Self {
        self.vision_padding = vision_padding;
        self
    }

    /// Validated `enabled`/`notBefore`/`expiresAt`/`policy` controls for this VLESS account.
    #[must_use]
    pub const fn control(&self) -> &crate::native::NativeAccountControl {
        &self.control
    }

    /// Deterministic non-credential account identifier (`vless:<sha256_hex_12>`, `L04-03`).
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Canonical 36-char lowercase UUID credential (redacted in `Debug` and ordinary logs).
    #[must_use]
    pub fn canonical_uuid(&self) -> &str {
        &self.canonical_uuid
    }

    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// The native display name, which does not participate in legacy email indexing.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.native_name.then_some(self.email.as_str())
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    #[must_use]
    pub const fn flow(&self) -> VlessFlow {
        self.flow
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }
}

impl fmt::Debug for VlessInboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessInboundUserPlan")
            .field("id", &"[redacted]")
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .field("flow", &self.flow)
            .field("flow_source_path", &self.flow_source_path)
            .field("vision_padding", &self.vision_padding)
            .finish_non_exhaustive()
    }
}

/// Validated TCP Brutal congestion control parameters for `multiplex.brutal`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeBrutalPlan {
    pub enabled: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

/// Supported native VLESS outbound `multiplex.protocol` backends.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeMultiplexProtocol {
    #[default]
    H2Mux,
    SMux,
    YaMux,
    MuxCool,
}

/// Validated inbound `vless.multiplex` (`sing-mux` demultiplexing) settings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeInboundMultiplexPlan {
    pub enabled: bool,
    pub require_padding: bool,
    pub brutal: Option<NativeBrutalPlan>,
}

/// Validated outbound `vless.multiplex` (`sing-mux` / `muxCool`) settings and pool watermarks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeOutboundMultiplexPlan {
    pub enabled: bool,
    pub protocol: NativeMultiplexProtocol,
    pub max_connections: u32,
    pub scale_up_streams: u32,
    pub max_streams_per_connection: u32,
    pub padding: bool,
    pub only_tcp: bool,
    pub brutal: Option<NativeBrutalPlan>,
}

/// VLESS outbound UDP encapsulation mode (`settings.udpEncoding`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VlessUdpEncoding {
    #[default]
    Xudp,
    Native,
    PacketAddr,
}

/// Validated VLESS outbound XUDP cross-session mux pool settings (`settings.xudpMux`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXudpMuxPlan {
    pub enabled: bool,
    pub max_connections: u32,
    pub max_sessions_per_connection: u32,
}

/// Validated Vision first-packet random padding parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisionPaddingPlan {
    pub long_threshold_bytes: u32,
    pub long_min_bytes: u32,
    pub long_max_bytes: u32,
    pub short_max_bytes: u32,
}

impl Default for VisionPaddingPlan {
    fn default() -> Self {
        Self {
            long_threshold_bytes: 900,
            long_min_bytes: 900,
            long_max_bytes: 1400,
            short_max_bytes: 256,
        }
    }
}

/// Validated VLESS inbound settings.
#[derive(Debug)]
pub struct VlessInboundPlan {
    users: Vec<VlessInboundUserPlan>,
    reverse_user_keys: Vec<[u8; 16]>,
    decryption: VlessInboundDecryptionPlan,
    udp_relay: bool,
    udp_nat: crate::NativeTunUdpNatPlan,
    native_route_id: Option<bool>,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    allows_vision: bool,
    multiplex: Option<NativeInboundMultiplexPlan>,
    fallbacks: Box<[crate::AnyTlsFallbackPlan]>,
}

impl VlessInboundPlan {
    pub(crate) fn native(
        users: Vec<VlessInboundUserPlan>,
        decryption: VlessInboundDecryptionPlan,
        udp_relay: bool,
        route_id_from_uuid: bool,
        default_flow: Option<VlessFlow>,
        allows_vision: bool,
    ) -> Self {
        Self {
            users,
            reverse_user_keys: Vec::new(),
            decryption,
            udp_relay,
            udp_nat: crate::NativeTunUdpNatPlan::default(),
            native_route_id: Some(route_id_from_uuid),
            default_flow,
            default_vision_padding: VisionPaddingPlan::default(),
            allows_vision,
            multiplex: None,
            fallbacks: Box::new([]),
        }
    }

    pub(crate) const fn with_default_vision_padding(
        mut self,
        vision_padding: VisionPaddingPlan,
    ) -> Self {
        self.default_vision_padding = vision_padding;
        self
    }

    pub(crate) const fn with_udp_nat(mut self, udp_nat: crate::NativeTunUdpNatPlan) -> Self {
        self.udp_nat = udp_nat;
        self
    }

    pub(crate) const fn with_multiplex(
        mut self,
        multiplex: Option<NativeInboundMultiplexPlan>,
    ) -> Self {
        self.multiplex = multiplex;
        self
    }

    pub(crate) fn with_fallbacks(mut self, fallbacks: Box<[crate::AnyTlsFallbackPlan]>) -> Self {
        self.fallbacks = fallbacks;
        self
    }

    #[must_use]
    pub fn fallbacks(&self) -> &[crate::AnyTlsFallbackPlan] {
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
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_nat(&self) -> crate::NativeTunUdpNatPlan {
        self.udp_nat
    }

    /// Whether this native inbound exposes the verified request's route ID.
    #[must_use]
    pub const fn route_id_from_uuid(&self) -> bool {
        matches!(self.native_route_id, Some(true))
    }

    /// Whether account authentication compares all bytes of the received UUID.
    #[must_use]
    pub const fn uses_exact_uuid(&self) -> bool {
        matches!(self.native_route_id, Some(false))
    }

    #[must_use]
    pub fn users(&self) -> &[VlessInboundUserPlan] {
        &self.users
    }

    #[must_use]
    pub fn reverse_user_keys(&self) -> &[[u8; 16]] {
        &self.reverse_user_keys
    }

    pub(crate) fn set_reverse_user_keys(&mut self, keys: Vec<[u8; 16]>) {
        self.reverse_user_keys = keys;
    }

    #[must_use]
    pub const fn decryption(&self) -> &VlessInboundDecryptionPlan {
        &self.decryption
    }
}

/// One validated outbound VLESS account.
pub struct VlessOutboundUserPlan {
    id: [u8; 16],
    email: String,
    level: u32,
    flow: VlessFlow,
    flow_source_path: String,
    vision_padding: VisionPaddingPlan,
    encryption: VlessOutboundEncryptionPlan,
}

impl VlessOutboundUserPlan {
    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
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
    pub const fn encryption(&self) -> &VlessOutboundEncryptionPlan {
        &self.encryption
    }
}

impl fmt::Debug for VlessOutboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessOutboundUserPlan")
            .field("id", &"[redacted]")
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .field("flow", &self.flow)
            .field("flow_source_path", &self.flow_source_path)
            .field("vision_padding", &self.vision_padding)
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Validated VLESS outbound endpoint and account.
#[derive(Debug)]
pub struct VlessOutboundPlan {
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    physical_resolver: Option<DnsResolverId>,
    physical_sources: DirectDialSources,
    user: VlessOutboundUserPlan,
    tcp_relay: bool,
    udp_relay: bool,
    multiplex: Option<NativeOutboundMultiplexPlan>,
    udp_encoding: VlessUdpEncoding,
    xudp_mux: Option<VlessXudpMuxPlan>,
    udp_association_mode: crate::UdpAssociationMode,
    is_native: bool,
}

impl VlessOutboundPlan {
    pub(crate) fn native(
        address: AddressPlan,
        port: u16,
        id: [u8; 16],
        flow: VlessFlow,
        flow_source_path: String,
        encryption: VlessOutboundEncryptionPlan,
        udp_relay: bool,
    ) -> Self {
        Self {
            address,
            port,
            unix_path: None,
            discovery: None,
            physical_resolver: None,
            physical_sources: DirectDialSources::default(),
            user: VlessOutboundUserPlan {
                id,
                email: String::new(),
                level: 0,
                flow,
                flow_source_path,
                vision_padding: VisionPaddingPlan::default(),
                encryption,
            },
            tcp_relay: true,
            udp_relay,
            multiplex: None,
            udp_encoding: VlessUdpEncoding::Xudp,
            xudp_mux: None,
            udp_association_mode: crate::UdpAssociationMode::Auto,
            is_native: true,
        }
    }

    pub(crate) fn with_unix_path(mut self, unix_path: Option<Box<str>>) -> Self {
        self.unix_path = unix_path;
        self
    }

    pub(crate) fn with_discovery(
        mut self,
        discovery: Option<crate::ServerDiscoveryPlan>,
    ) -> Self {
        self.discovery = discovery;
        self
    }

    pub(crate) const fn with_tcp_relay(mut self, tcp_relay: bool) -> Self {
        self.tcp_relay = tcp_relay;
        self
    }

    pub(crate) const fn with_multiplex(
        mut self,
        multiplex: Option<NativeOutboundMultiplexPlan>,
    ) -> Self {
        self.multiplex = multiplex;
        self
    }

    pub(crate) const fn with_udp_encoding(mut self, udp_encoding: VlessUdpEncoding) -> Self {
        self.udp_encoding = udp_encoding;
        self
    }

    pub(crate) const fn with_xudp_mux(mut self, xudp_mux: Option<VlessXudpMuxPlan>) -> Self {
        self.xudp_mux = xudp_mux;
        self
    }

    pub(crate) const fn with_udp_association_mode(
        mut self,
        mode: crate::UdpAssociationMode,
    ) -> Self {
        self.udp_association_mode = mode;
        self
    }

    pub(crate) const fn with_vision_padding(mut self, vision_padding: VisionPaddingPlan) -> Self {
        self.user.vision_padding = vision_padding;
        self
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.user.vision_padding
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.unix_path.as_deref()
    }

    #[must_use]
    pub const fn is_unix(&self) -> bool {
        self.unix_path.is_some()
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.discovery.as_ref()
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeOutboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub const fn udp_encoding(&self) -> VlessUdpEncoding {
        self.udp_encoding
    }

    #[must_use]
    pub const fn xudp_mux(&self) -> Option<&VlessXudpMuxPlan> {
        self.xudp_mux.as_ref()
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        self.udp_association_mode
    }

    /// Resolver selected for the proxy's physical server address.
    #[must_use]
    pub const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    /// Literal source addresses for the proxy's physical socket.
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

    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn user(&self) -> &VlessOutboundUserPlan {
        &self.user
    }
}

pub(crate) fn parse_inbound_decryption(
    input: &str,
    path: &str,
) -> Result<VlessInboundDecryptionPlan, ConfigError> {
    if input == "none" {
        return Ok(VlessInboundDecryptionPlan::None);
    }
    if input.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS inbound decryption must be set to none or a supported encryption suite",
        ));
    }
    let parts = input.split('.').collect::<Vec<_>>();
    let [suite_name, xor_part, sec_part, rest @ ..] = parts.as_slice() else {
        return Err(unsupported_value(path));
    };
    if *suite_name != ENCRYPTION_NAME || rest.is_empty() {
        return Err(unsupported_value(path));
    }
    let xor_mode = parse_xor_mode(xor_part, path)?;
    let seconds = sec_part.strip_suffix('s').unwrap_or(sec_part);
    let (seconds_from, seconds_to) = parse_seconds_range(seconds, path)?;
    let (padding, keys) = split_padding_and_keys(rest, path)?;
    let secret_keys = keys
        .into_iter()
        .map(|key| parse_secret_key(key, path))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VlessInboundDecryptionPlan::MlKem768X25519Plus {
        xor_mode,
        seconds_from,
        seconds_to,
        closed_ticket_range: false,
        ticket_limits: None,
        padding: parse_padding(padding, path)?,
        secret_keys,
    })
}

pub(crate) fn parse_outbound_encryption(
    input: &str,
    path: &str,
) -> Result<VlessOutboundEncryptionPlan, ConfigError> {
    if input == "none" {
        return Ok(VlessOutboundEncryptionPlan::None);
    }
    if input.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS outbound encryption must be set to none or a supported encryption suite",
        ));
    }
    let parts = input.split('.').collect::<Vec<_>>();
    let [suite_name, xor_part, rtt_part, rest @ ..] = parts.as_slice() else {
        return Err(unsupported_value(path));
    };
    if *suite_name != ENCRYPTION_NAME || rest.is_empty() {
        return Err(unsupported_value(path));
    }
    let xor_mode = parse_xor_mode(xor_part, path)?;
    let round_trip = match *rtt_part {
        "0rtt" => VlessRoundTrip::ZeroRtt,
        "1rtt" => VlessRoundTrip::OneRtt,
        _ => return Err(unsupported_value(path)),
    };
    let (padding, keys) = split_padding_and_keys(rest, path)?;
    let public_keys = keys
        .into_iter()
        .map(|key| parse_public_key(key, path))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VlessOutboundEncryptionPlan::MlKem768X25519Plus {
        xor_mode,
        round_trip,
        padding: parse_padding(padding, path)?,
        public_keys,
    })
}

fn split_padding_and_keys<'a>(
    parts: &'a [&'a str],
    path: &str,
) -> Result<(Vec<&'a str>, Vec<&'a str>), ConfigError> {
    let mut padding = Vec::new();
    let mut keys = Vec::new();
    let mut saw_key = false;
    for &part in parts {
        if part.len() < 20 {
            if saw_key {
                return Err(invalid_value(
                    path,
                    "VLESS padding components must precede every encoded key",
                ));
            }
            padding.push(part);
        } else {
            saw_key = true;
            keys.push(part);
        }
    }
    if keys.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS encryption must contain at least one encoded key",
        ));
    }
    Ok((padding, keys))
}

fn parse_padding(parts: Vec<&str>, path: &str) -> Result<Option<VlessPaddingPlan>, ConfigError> {
    if parts.is_empty() {
        return Ok(None);
    }
    let mut lengths = Vec::new();
    let mut gaps_millis = Vec::new();
    let mut maximum_length = 0_u32;
    for (index, part) in parts.into_iter().enumerate() {
        let components = part.split('-').collect::<Vec<_>>();
        let [prob_part, from_part, to_part] = components.as_slice() else {
            return Err(invalid_value(
                path,
                "VLESS padding components must use probability-from-to syntax",
            ));
        };
        if prob_part.is_empty() || from_part.is_empty() || to_part.is_empty() {
            return Err(invalid_value(
                path,
                "VLESS padding components must use probability-from-to syntax",
            ));
        }
        let probability = prob_part
            .parse::<u8>()
            .ok()
            .filter(|value| *value <= 100)
            .ok_or_else(|| invalid_value(path, "padding probability must be from 0 to 100"))?;
        let from = from_part
            .parse::<u32>()
            .map_err(|_| invalid_value(path, "padding range must contain unsigned integers"))?;
        let to = to_part
            .parse::<u32>()
            .map_err(|_| invalid_value(path, "padding range must contain unsigned integers"))?;
        if from > to {
            return Err(invalid_value(path, "padding range cannot be inverted"));
        }
        let range = VlessPaddingRange {
            probability_percent: probability,
            from,
            to,
        };
        if index == 0 && (u32::from(probability) < 100 || from < 35 || to < 35) {
            return Err(invalid_value(
                path,
                "first padding length must have probability 100 and bounds of at least 35",
            ));
        }
        if index.is_multiple_of(2) {
            maximum_length = maximum_length
                .checked_add(to)
                .ok_or_else(|| invalid_value(path, "total padding length overflows"))?;
            lengths.push(range);
        } else {
            gaps_millis.push(range);
        }
    }
    if maximum_length > 65_553 {
        return Err(invalid_value(
            path,
            "total padding length must not exceed 65553 bytes",
        ));
    }
    Ok(Some(VlessPaddingPlan {
        lengths,
        gaps_millis,
        closed: false,
    }))
}

fn parse_xor_mode(value: &str, path: &str) -> Result<VlessXorMode, ConfigError> {
    match value {
        "native" => Ok(VlessXorMode::Native),
        "xorpub" => Ok(VlessXorMode::XorPublic),
        "random" => Ok(VlessXorMode::Random),
        _ => Err(unsupported_value(path)),
    }
}

fn parse_seconds_range(value: &str, path: &str) -> Result<(u64, Option<u64>), ConfigError> {
    let (from, to) = value
        .split_once('-')
        .map_or((value, None), |(from, to)| (from, Some(to)));
    let from = from
        .parse::<u64>()
        .map_err(|_| invalid_value(path, "ticket lifetime must be an unsigned integer or range"))?;
    let to = to
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                invalid_value(path, "ticket lifetime must be an unsigned integer or range")
            })
        })
        .transpose()?;
    if to.is_some_and(|to| from > to) {
        return Err(invalid_value(
            path,
            "ticket lifetime range cannot be inverted",
        ));
    }
    Ok((from, to))
}

pub(crate) fn parse_public_key(value: &str, path: &str) -> Result<VlessPublicKey, ConfigError> {
    match value.len() {
        43 => decode_base64url(value, X25519_KEY_LEN, path)?
            .try_into()
            .map(VlessPublicKey::X25519)
            .map_err(|_| invalid_value(path, "invalid X25519 public-key length")),
        1_579 => decode_base64url(value, MLKEM768_PUBLIC_KEY_LEN, path)?
            .into_boxed_slice()
            .try_into()
            .map(VlessPublicKey::MlKem768)
            .map_err(|_| invalid_value(path, "invalid ML-KEM-768 public-key length")),
        _ => Err(invalid_value(
            path,
            "VLESS outbound keys must decode to 32 or 1184 bytes",
        )),
    }
}

pub(crate) fn parse_secret_key(value: &str, path: &str) -> Result<VlessSecretKey, ConfigError> {
    match value.len() {
        43 => decode_secret_fixed_base64url(value, path).map(VlessSecretKey::X25519),
        86 => decode_secret_fixed_base64url(value, path).map(VlessSecretKey::MlKem768),
        _ => Err(invalid_value(
            path,
            "VLESS inbound keys must decode to 32 or 64 bytes",
        )),
    }
}

pub(crate) fn uuid_v5_nil(input: &[u8]) -> [u8; 16] {
    let mut namespaced = Zeroizing::new(Vec::with_capacity(16 + input.len()));
    namespaced.extend_from_slice(&[0_u8; 16]);
    namespaced.extend_from_slice(input);
    let digest = legacy_sha1::digest(&namespaced);
    let mut uuid = [0_u8; 16];
    for (dst, &src) in uuid.iter_mut().zip(digest.iter()) {
        *dst = src;
    }
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

fn unsupported_value(path: &str) -> ConfigError {
    ConfigError::new(
        path,
        ConfigErrorKind::InvalidValue {
            reason: "value is outside the implemented VLESS compatibility surface",
        },
    )
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
mod tests {
    use super::uuid_v5_nil;

    #[test]
    fn uuid_v5_nil_matches_rfc4122_sha1_derivation() {
        let id = uuid_v5_nil(b"example");
        assert_eq!(
            id,
            [
                0xfe, 0xb5, 0x44, 0x31, 0x30, 0x1b, 0x52, 0xbb, 0xa6, 0xdd, 0xe1, 0xe9, 0x3e, 0x81,
                0xbb, 0x9e,
            ]
        );
        assert_eq!(id[6] >> 4, 5);
        assert_eq!(id[8] >> 6, 2);
    }
}
