#![allow(clippy::doc_markdown, reason = "VMess is the canonical protocol name")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, NativeConnectionPolicyPlan, parse_account_control,
    vmess_account_id,
};
use super::security::Role;
use super::tun::TunHostPlatform;
use super::vless::{
    decode_uuid, parse_inbound_multiplex, parse_outbound_multiplex, parse_xudp_mux, uuid,
    validate_uuid_display_name,
};
use super::{
    integer, invalid, missing, optional_bool, optional_string, required_string, take_array,
    take_object, wrong_type,
};
use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::{
    AddressPlan, ConfigError, ConfigWarning, DirectDialSources, NativeInboundMultiplexPlan,
    NativeOutboundMultiplexPlan, StreamNetwork, StreamPlan, StreamSecurityPlan, VlessFlow,
    VlessUdpEncoding, VlessXudpMuxPlan,
};

/// Default per-inbound VMess replay and session-history capacity.
pub const DEFAULT_VMESS_MAX_REPLAYS: usize = 65_536;

/// Allowed payload cipher policy on a native VMess inbound.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessInboundCipherPolicy {
    /// AEAD-only when outer `security.type == "none"`; AEAD + `none`/`zero` under TLS/REALITY.
    #[default]
    Auto,
    /// Always allow only AEAD payload ciphers regardless of outer security.
    AeadOnly,
    /// Always allow AEAD, `none`, and `zero` payloads regardless of outer security.
    Any,
}

/// Selected payload cipher on a native VMess outbound.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessOutboundCipher {
    /// Hardware-adaptive AEAD (`aes-128-gcm` or `chacha20-poly1305`); never downgrades to `zero`.
    #[default]
    Auto,
    /// Explicit AES-128-GCM AEAD.
    Aes128Gcm,
    /// Explicit ChaCha20-Poly1305 AEAD.
    ChaCha20Poly1305,
    /// Plaintext unauthenticated payload (`Security = 0x05`, unchunked on stream).
    None,
    /// Plaintext length-prefixed payload (`Security = 0x05`).
    Zero,
}

impl VmessOutboundCipher {
    /// Reports whether this cipher encrypts and authenticates chunks with AEAD.
    #[must_use]
    pub const fn is_aead(self) -> bool {
        matches!(self, Self::Auto | Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    /// Reports whether this cipher sends plaintext payloads (`none` or `zero`).
    #[must_use]
    pub const fn is_plaintext(self) -> bool {
        !self.is_aead()
    }

    pub(crate) const fn to_legacy_security(self) -> crate::VmessSecurity {
        match self {
            Self::Aes128Gcm => crate::VmessSecurity::Aes128Gcm,
            Self::ChaCha20Poly1305 => crate::VmessSecurity::ChaCha20Poly1305,
            Self::Auto | Self::None | Self::Zero => crate::VmessSecurity::Auto,
        }
    }
}

/// Chunk-length authentication and nonce hardening mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessAuthLengthPlan {
    /// Standard SHAKE128 length masking + 16-bit chunk counter (5-core compatible).
    #[default]
    Off,
    /// Upstream `Option = 0x10` authenticated chunk length (4-core compatible; response nonce reuse).
    Legacy,
    /// Weneed-only hardened `Option = 0x20` (directional keys + 64-bit XOR chunk nonces).
    Strict,
}

/// One validated VMess inbound account.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeVmessInboundUser {
    id: [u8; 16],
    account_id: Box<str>,
    name: String,
    control: NativeAccountControl,
}

impl NativeVmessInboundUser {
    /// Returns the decoded 16-byte VMess user UUID.
    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Returns the non-credential domain-separated `accountId` (`vmess:<12hex>`).
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Returns the optional display name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns per-user lifecycle and policy overrides.
    #[must_use]
    pub const fn control(&self) -> &NativeAccountControl {
        &self.control
    }
}

impl fmt::Debug for NativeVmessInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeVmessInboundUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Validated native JSON `protocol: "vmess"` inbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeVmessInboundPlan {
    users: Vec<NativeVmessInboundUser>,
    cipher_policy: VmessInboundCipherPolicy,
    udp_relay: bool,
    udp_nat: super::tun::NativeTunUdpNatPlan,
    max_replays: usize,
    multiplex: Option<NativeInboundMultiplexPlan>,
    unix_listen: Option<(Box<str>, Option<u32>)>,
}

impl NativeVmessInboundPlan {
    /// Returns configured VMess inbound accounts.
    #[must_use]
    pub fn users(&self) -> &[NativeVmessInboundUser] {
        &self.users
    }

    /// Returns the allowed payload cipher policy.
    #[must_use]
    pub const fn cipher_policy(&self) -> VmessInboundCipherPolicy {
        self.cipher_policy
    }

    /// Reports whether inner UDP traffic (native, packetAddr, Mux.Cool/XUDP, sing-mux) is allowed.
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    /// Returns the validated `settings.udpNat` policy.
    #[must_use]
    pub const fn udp_nat(&self) -> super::tun::NativeTunUdpNatPlan {
        self.udp_nat
    }

    /// Returns the per-inbound isolated replay/session history capacity.
    #[must_use]
    pub const fn max_replays(&self) -> usize {
        self.max_replays
    }

    /// Returns optional `sing-mux` inbound settings.
    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeInboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    /// Returns optional `(unixPath, unixMode)` Unix domain listener configuration.
    #[must_use]
    pub fn unix_listen(&self) -> Option<(&str, Option<u32>)> {
        self.unix_listen
            .as_ref()
            .map(|(path, mode)| (path.as_ref(), *mode))
    }

    #[must_use]
    pub(crate) fn with_unix_listen(mut self, unix: Option<(Box<str>, Option<u32>)>) -> Self {
        self.unix_listen = unix;
        self
    }
}

impl fmt::Debug for NativeVmessInboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeVmessInboundPlan")
            .field("user_count", &self.users.len())
            .field("cipher_policy", &self.cipher_policy)
            .field("udp_relay", &self.udp_relay)
            .field("udp_nat", &self.udp_nat)
            .field("max_replays", &self.max_replays)
            .field("multiplex", &self.multiplex)
            .field("unix_listen", &self.unix_listen)
            .finish()
    }
}

/// Validated native JSON `protocol: "vmess"` outbound plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeVmessOutboundPlan {
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    uuid: [u8; 16],
    cipher: VmessOutboundCipher,
    global_padding: bool,
    authenticated_length: VmessAuthLengthPlan,
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: VlessUdpEncoding,
    xudp_mux: Option<VlessXudpMuxPlan>,
    udp_association_mode: super::tun::UdpAssociationMode,
    multiplex: Option<NativeOutboundMultiplexPlan>,
    physical_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
}

impl NativeVmessOutboundPlan {
    /// Returns the server address (loopback placeholder when `unix_path` is set).
    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    /// Returns the server TCP/UDP port (`0` when `unix_path` is set).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the optional Unix domain socket path for `server.unixPath`.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.unix_path.as_deref()
    }

    /// Returns optional `server.discovery` settings.
    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.discovery.as_ref()
    }

    /// Reports whether this outbound dials a Unix domain socket rather than TCP/UDP host:port.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        self.unix_path.is_some()
    }

    /// Returns the 16-byte VMess client UUID.
    #[must_use]
    pub const fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    /// Returns the configured VMess payload cipher.
    #[must_use]
    pub const fn cipher(&self) -> VmessOutboundCipher {
        self.cipher
    }

    /// Reports whether `Option = 0x08` SHAKE128 global chunk padding is enabled.
    #[must_use]
    pub const fn global_padding(&self) -> bool {
        self.global_padding
    }

    /// Returns the chunk length authentication mode (`Off`, `Legacy`, or `Strict`).
    #[must_use]
    pub const fn authenticated_length(&self) -> VmessAuthLengthPlan {
        self.authenticated_length
    }

    /// Reports whether TCP traffic forwarding is enabled (`L10-05`).
    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    /// Reports whether UDP traffic forwarding is enabled (`L10-05`).
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    /// Returns the configured UDP encapsulation (`native`, `xudp`, or `packetAddr`).
    #[must_use]
    pub const fn udp_encoding(&self) -> VlessUdpEncoding {
        self.udp_encoding
    }

    /// Returns the configured node-level UDP association isolation mode.
    #[must_use]
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    /// Returns optional `xudpMux` connection-pool configuration.
    #[must_use]
    pub const fn xudp_mux(&self) -> Option<&VlessXudpMuxPlan> {
        self.xudp_mux.as_ref()
    }

    /// Returns optional `multiplex` (`sing-mux` or `muxCool`) configuration.
    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeOutboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    /// Returns the explicit `dial.domainResolver` if configured.
    #[must_use]
    pub const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    /// Returns physical dial source selectors (`dial` / `general.defaults.outbound`).
    #[must_use]
    pub const fn dial_sources(&self) -> DirectDialSources {
        self.dial_sources
    }

    #[must_use]
    pub(crate) fn with_physical_dial(
        mut self,
        resolver: Option<DnsResolverId>,
        sources: DirectDialSources,
    ) -> Self {
        self.physical_resolver = resolver;
        self.dial_sources = sources;
        self
    }
}

impl fmt::Debug for NativeVmessOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeVmessOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("unix_path", &self.unix_path)
            .field("uuid", &"[redacted]")
            .field("cipher", &self.cipher)
            .field("global_padding", &self.global_padding)
            .field("authenticated_length", &self.authenticated_length)
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_encoding", &self.udp_encoding)
            .field("xudp_mux", &self.xudp_mux)
            .field("multiplex", &self.multiplex)
            .field("physical_resolver", &self.physical_resolver)
            .field("dial_sources", &self.dial_sources)
            .finish_non_exhaustive()
    }
}

struct ParsedOutboundServer {
    address_path: Option<String>,
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
}

/// Parses one native JSON `protocol: "vmess"` inbound.
#[allow(
    clippy::too_many_lines,
    reason = "sequential JSON field validation for VMess inbound schema"
)]
pub(super) fn parse_inbound(
    object: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<(NativeVmessInboundPlan, StreamPlan), ConfigError> {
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
    if object.get_exact("fallbacks").is_some() {
        return Err(invalid(
            object.field_path("fallbacks"),
            "VMess inbound does not support fallbacks",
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
    let (multiplex, _) = parse_inbound_multiplex(object, tun_platform, warnings)?;

    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| super::empty_object(object.field_path("settings")));
    if settings.get_exact("tls").is_some() {
        return Err(invalid(
            settings.field_path("tls"),
            "VMess inbound security must use top-level inbound.security, not settings.tls",
        ));
    }
    if settings.get_exact("fallbacks").is_some() {
        return Err(invalid(
            settings.field_path("fallbacks"),
            "VMess inbound does not support fallbacks",
        ));
    }
    if settings.get_exact("alterId").is_some() {
        return Err(invalid(
            settings.field_path("alterId"),
            "VMess alterId is forbidden; only pure AEAD (alterId 0) is supported",
        ));
    }

    let cipher_policy_path = settings.field_path("cipherPolicy");
    let cipher_policy = match optional_string(&mut settings, "cipherPolicy")?.as_deref() {
        None | Some("auto") => VmessInboundCipherPolicy::Auto,
        Some("aeadOnly") => VmessInboundCipherPolicy::AeadOnly,
        Some("any") => VmessInboundCipherPolicy::Any,
        Some(_) => {
            return Err(invalid(
                &cipher_policy_path,
                "unsupported VMess cipherPolicy (expected auto, aeadOnly, or any)",
            ));
        }
    };
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let udp_nat = super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "VMess settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    let max_replays = parse_inbound_limits(&mut settings)?;

    let users_path = settings.field_path("users");
    let values = take_array(&mut settings, "users")?;
    settings.finish()?;
    if values.is_empty() {
        warnings.push(ConfigWarning {
            path: users_path.clone(),
            message: "VMess inbound has no accounts and will reject authentication".into(),
        });
    }

    let mut ids = HashMap::new();
    let mut staged = Vec::with_capacity(values.len());
    for (index, value) in values.into_iter().enumerate() {
        let path = format!("{users_path}[{index}]");
        let mut user = JsonObject::from_value(value, path.clone())?;
        if user.get_exact("alterId").is_some() {
            return Err(invalid(
                user.field_path("alterId"),
                "VMess alterId is forbidden; only pure AEAD (alterId 0) is supported",
            ));
        }
        let uuid_path = user.field_path("uuid");
        let id = uuid(
            &Zeroizing::new(required_string(&mut user, "uuid")?),
            &uuid_path,
            warnings,
        )?;
        if ids.insert(id, index).is_some() {
            return Err(invalid(&uuid_path, "duplicate decoded UUID"));
        }
        let name = optional_string(&mut user, "name")?.unwrap_or_default();
        let control = parse_account_control(&mut user, policy_refs, startup_now_ms, warnings)?;
        user.finish()?;
        staged.push((id, name, control, path));
    }

    let users = staged
        .into_iter()
        .enumerate()
        .map(|(index, (id, name, control, path))| {
            if let Some(name_uuid) = (name.len() == 36).then(|| decode_uuid(&name)).flatten() {
                let name_path = format!("{path}.name");
                if ids.get(&name_uuid).is_some_and(|other| *other != index) {
                    return Err(invalid(
                        &name_path,
                        "VMess display name matches another account's UUID",
                    ));
                }
                warnings.push(ConfigWarning {
                    path: name_path,
                    message:
                        "a UUID-shaped VMess name is only addressable as a credential identity"
                            .into(),
                });
            }
            Ok(NativeVmessInboundUser {
                id,
                account_id: vmess_account_id(&id),
                name,
                control,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok((
        NativeVmessInboundPlan {
            users,
            cipher_policy,
            udp_relay,
            udp_nat,
            max_replays,
            multiplex,
            unix_listen: None,
        },
        stream,
    ))
}

fn parse_inbound_limits(settings: &mut JsonObject) -> Result<usize, ConfigError> {
    let Some(mut limits_obj) = take_object(settings, "limits")? else {
        return Ok(DEFAULT_VMESS_MAX_REPLAYS);
    };
    let max_replays = match limits_obj.take_exact("maxReplays") {
        None => DEFAULT_VMESS_MAX_REPLAYS,
        Some(value) => {
            let path = limits_obj.field_path("maxReplays");
            let n = integer(&path, &value)?;
            usize::try_from(n)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    invalid(&path, "VMess limits.maxReplays must be a positive integer")
                })?
        }
    };
    limits_obj.finish()?;
    Ok(max_replays)
}

/// Parses one native JSON `protocol: "vmess"` outbound.
#[allow(
    clippy::too_many_lines,
    reason = "sequential JSON field validation across server, transport, security, and settings"
)]
pub(super) fn parse_outbound(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    mut dial: super::xhttp_download::Dial<'_>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeVmessOutboundPlan, StreamPlan), ConfigError> {
    let hopping_peek = super::quic::peek_xhttp_hopping(object)?;
    let ParsedOutboundServer {
        address_path,
        address,
        port: port_number,
        unix_path,
        discovery,
    } = parse_outbound_server(object, hopping_peek.as_ref(), tun_platform)?;
    dial.parent_unix_path.clone_from(&unix_path);
    dial.parent_discovery.clone_from(&discovery);
    let has_detour = dial.parent_options.detour.is_some();

    let sec_settings = object
        .get_exact("security")
        .and_then(|sec| sec.get("settings"));
    if hopping_peek.as_ref().is_some_and(|p| p.first_ip.is_some())
        && object
            .get_exact("security")
            .is_some_and(|sec| sec.get("type").and_then(Value::as_str) == Some("tls"))
        && sec_settings.and_then(|st| st.get("serverName")).is_none()
        && sec_settings
            .and_then(|st| st.get("verifyServerNames"))
            .is_none()
        && sec_settings
            .and_then(|st| st.get("insecure"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(invalid(
            format!("{}.settings.serverName", object.field_path("security")),
            "hopping.ips with insecure: false requires security.settings.serverName or verifyServerNames",
        ));
    }

    let stream = super::transport::parse(
        object,
        Role::Client(&address, port_number),
        certificates,
        limits,
        general_quic,
        Some(dial),
        warnings,
    )?;
    let multiplex = take_object(object, "multiplex")?;

    let mut settings =
        take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    if settings.get_exact("alterId").is_some() {
        return Err(invalid(
            settings.field_path("alterId"),
            "VMess alterId is forbidden; only pure AEAD (alterId 0) is supported",
        ));
    }
    if settings.get_exact("experiments").is_some() {
        return Err(invalid(
            settings.field_path("experiments"),
            "VMess experiments is forbidden; use globalPadding and authenticatedLength",
        ));
    }

    let uuid_path = settings.field_path("uuid");
    let client_uuid = uuid(
        &Zeroizing::new(required_string(&mut settings, "uuid")?),
        &uuid_path,
        warnings,
    )?;

    let cipher = parse_outbound_cipher(&mut settings)?;
    let global_padding = parse_global_padding(&mut settings, cipher)?;
    let authenticated_length = parse_authenticated_length(&mut settings, cipher, warnings)?;

    let tcp_relay_path = settings.field_path("tcpRelay");
    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &tcp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let udp_encoding_path = settings.field_path("udpEncoding");
    let explicit_udp_encoding = optional_string(&mut settings, "udpEncoding")?;
    let parsed_udp_encoding = match explicit_udp_encoding.as_deref() {
        None => None,
        Some("native") => Some(VlessUdpEncoding::Native),
        Some("xudp") => Some(VlessUdpEncoding::Xudp),
        Some("packetAddr") => Some(VlessUdpEncoding::PacketAddr),
        Some(_) => {
            return Err(invalid(
                &udp_encoding_path,
                "unsupported VMess udpEncoding (expected native, xudp, or packetAddr)",
            ));
        }
    };
    if !udp_relay && parsed_udp_encoding.is_some() {
        return Err(invalid(
            &udp_encoding_path,
            "udpEncoding requires udpRelay enabled",
        ));
    }
    let udp_encoding = parsed_udp_encoding.unwrap_or(VlessUdpEncoding::Native);

    let xudp_mux_path = settings.field_path("xudpMux");
    let mut xudp_mux = parse_xudp_mux(&mut settings, false, warnings)?;
    if xudp_mux.as_ref().is_some_and(|m| m.enabled)
        && (!udp_relay || udp_encoding != VlessUdpEncoding::Xudp)
    {
        return Err(invalid(
            &xudp_mux_path,
            "xudpMux requires udpRelay: true and udpEncoding: \"xudp\"",
        ));
    }
    let udp_association_mode =
        super::tun::parse_udp_association_mode(&mut settings, udp_relay, None, false, warnings)?;
    settings.finish()?;

    let explicit_non_default_udp = explicit_udp_encoding
        .as_deref()
        .is_some_and(|value| value != "native");
    let multiplex = parse_outbound_multiplex(
        multiplex,
        &super::vless::OutboundMultiplexContext {
            flow: VlessFlow::None,
            is_reverse_bound: false,
            stream: &stream,
            explicit_udp_encoding: explicit_non_default_udp,
            udp_encoding_path: &udp_encoding_path,
            general_limits: limits,
            tun_platform,
        },
        &mut xudp_mux,
        warnings,
    )?;

    if let Some(addr_path) = address_path
        && matches!(stream.security(), StreamSecurityPlan::None)
        && needs_public_warning(&address)
    {
        if cipher.is_plaintext() {
            if !has_detour {
                warnings.push(ConfigWarning {
                    path: addr_path,
                    message: "high severity (L17-01): VMess outbound with cipher \"none\" or \"zero\" has no encryption on its connection to this potentially public server".into(),
                });
            }
        } else if stream.network() == StreamNetwork::Tcp {
            warnings.push(ConfigWarning {
                path: addr_path,
                message: "VMess AEAD outbound over raw TCP without TLS or REALITY lacks forward secrecy and exposes a high-entropy random stream to this potentially public server".into(),
            });
        }
    }

    Ok((
        NativeVmessOutboundPlan {
            address,
            port: port_number,
            unix_path,
            discovery,
            uuid: client_uuid,
            cipher,
            global_padding,
            authenticated_length,
            tcp_relay,
            udp_relay,
            udp_encoding,
            xudp_mux,
            udp_association_mode,
            multiplex,
            physical_resolver: None,
            dial_sources: DirectDialSources::default(),
        },
        stream,
    ))
}

fn parse_outbound_server(
    object: &mut JsonObject,
    hopping_peek: Option<&super::quic::HoppingPeek>,
    tun_platform: TunHostPlatform,
) -> Result<ParsedOutboundServer, ConfigError> {
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        hopping_peek,
        tun_platform,
    )?;
    let (address, port, unix_path, discovery) = match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Unix { path, .. } => (
            AddressPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            0,
            Some(path),
            None,
        ),
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => (address, port, None, discovery),
    };
    Ok(ParsedOutboundServer {
        address_path: parsed.address_path,
        address,
        port,
        unix_path,
        discovery,
    })
}

fn parse_outbound_cipher(settings: &mut JsonObject) -> Result<VmessOutboundCipher, ConfigError> {
    let path = settings.field_path("cipher");
    match optional_string(settings, "cipher")?.as_deref() {
        None | Some("auto") => Ok(VmessOutboundCipher::Auto),
        Some("aes-128-gcm") => Ok(VmessOutboundCipher::Aes128Gcm),
        Some("chacha20-poly1305") => Ok(VmessOutboundCipher::ChaCha20Poly1305),
        Some("none") => Ok(VmessOutboundCipher::None),
        Some("zero") => Ok(VmessOutboundCipher::Zero),
        Some("aes-128-cfb" | "aes-128-ctr") => Err(invalid(
            &path,
            "legacy stream ciphers aes-128-cfb and aes-128-ctr are forbidden in VMess",
        )),
        Some(_) => Err(invalid(
            &path,
            "unsupported VMess cipher (expected auto, aes-128-gcm, chacha20-poly1305, none, or zero)",
        )),
    }
}

fn parse_global_padding(
    settings: &mut JsonObject,
    cipher: VmessOutboundCipher,
) -> Result<bool, ConfigError> {
    let path = settings.field_path("globalPadding");
    match optional_bool(settings, "globalPadding")? {
        Some(true) if cipher.is_plaintext() => Err(invalid(
            &path,
            "globalPadding cannot be enabled with cipher \"none\" or \"zero\"",
        )),
        Some(value) => Ok(value),
        None => Ok(cipher.is_aead()),
    }
}

fn parse_authenticated_length(
    settings: &mut JsonObject,
    cipher: VmessOutboundCipher,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<VmessAuthLengthPlan, ConfigError> {
    let path = settings.field_path("authenticatedLength");
    let mode = match settings.take_exact("authenticatedLength") {
        None => VmessAuthLengthPlan::Off,
        Some(Value::String(value)) => match value.as_str() {
            "off" => VmessAuthLengthPlan::Off,
            "legacy" => VmessAuthLengthPlan::Legacy,
            "strict" => VmessAuthLengthPlan::Strict,
            _ => {
                return Err(invalid(
                    &path,
                    "VMess authenticatedLength must be \"off\", \"legacy\", or \"strict\"",
                ));
            }
        },
        Some(_) => {
            return Err(wrong_type(
                &path,
                "string (\"off\", \"legacy\", or \"strict\")",
            ));
        }
    };
    if cipher.is_plaintext() && mode != VmessAuthLengthPlan::Off {
        return Err(invalid(
            &path,
            "authenticatedLength requires an AEAD cipher",
        ));
    }
    if mode == VmessAuthLengthPlan::Legacy {
        warnings.push(ConfigWarning {
            path,
            message: "authenticatedLength \"legacy\" (Option = 0x10) triggers upstream bidirectional AEAD nonce reuse on server responses; use \"strict\" only when both peers are Weneed".into(),
        });
    }
    Ok(mode)
}

fn needs_public_warning(address: &AddressPlan) -> bool {
    match address {
        AddressPlan::Ip(ip) => !weneed_routing_core::is_non_global(*ip),
        AddressPlan::Domain(_) => true,
    }
}

/// Dynamic VMess user validation parameters matching native startup validation (`L14-01`).
pub struct VmessLiveUserInput<'a> {
    pub raw_uuid: &'a str,
    pub name: &'a str,
    pub flow: Option<&'a str>,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated dynamic VMess account ready for insertion into live `VmessInboundRuntime`.
pub struct VmessLiveUserValidated {
    pub id: [u8; 16],
    pub account_id: Box<str>,
    pub canonical_uuid: Zeroizing<Box<str>>,
    pub control: NativeAccountControl,
    pub warnings: Vec<String>,
}

/// Validates one dynamically added VMess user against startup uniqueness and policy rules.
///
/// # Errors
/// Returns a concise error if UUID decoding, duplicate check, forbidden `flow`,
/// UUID-vs-name namespace isolation, validity window, or `policy` fails.
pub fn validate_vmess_live_user(
    input: &VmessLiveUserInput<'_>,
    existing_ids: &[[u8; 16]],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<VmessLiveUserValidated, String> {
    let mut cfg_warnings = Vec::new();
    let id = uuid(input.raw_uuid, "$.uuid", &mut cfg_warnings).map_err(|e| e.to_string())?;
    if existing_ids.contains(&id) {
        return Err("duplicate decoded UUID".to_owned());
    }
    if let Some(flow) = input.flow
        && !flow.is_empty()
    {
        return Err("VMess accounts do not accept flow".to_owned());
    }
    let mut warnings: Vec<String> = cfg_warnings
        .into_iter()
        .map(|w| w.message.into_owned())
        .collect();
    validate_uuid_display_name(input.name, Some(id), existing_ids, "VMess", &mut warnings)?;
    if let Some(policy_name) = input.policy
        && (policy_name.is_empty() || connection_policy.profile(policy_name).is_none())
    {
        return Err(format!("unknown connectionPolicy profile '{policy_name}'"));
    }
    if let (Some(nb), Some(exp)) = (input.not_before_unix_ms, input.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    Ok(VmessLiveUserValidated {
        id,
        account_id: vmess_account_id(&id),
        canonical_uuid: Zeroizing::new(crate::vless::format_canonical_vless_uuid(&id).into_boxed_str()),
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
        warnings,
    })
}

/// Validates mutable fields on `PATCH /api/v1/inbounds/{tag}/users/{id}` for VMess (`L14-01`).
///
/// # Errors
/// Returns a concise error if `name` collides with another account's UUID or a non-empty `flow` is supplied.
pub fn validate_vmess_live_user_name(
    name: &str,
    self_id: [u8; 16],
    existing_ids: &[[u8; 16]],
    flow_str: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(flow) = flow_str
        && !flow.is_empty()
    {
        return Err("VMess accounts do not accept flow".to_owned());
    }
    validate_uuid_display_name(name, Some(self_id), existing_ids, "VMess", warnings)
}

#[cfg(test)]
#[path = "../unit_tests/native_vmess_tests.rs"]
mod tests;

