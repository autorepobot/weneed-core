// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON configuration models, parsers, and cryptographic derivation helpers
//! for the Nowhere Protocol (`protocol = "nowhere"` Portal inbound and Vector outbound).

use std::num::NonZeroU32;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::{AddressPlan, ConfigError, ConfigWarning, NativeQuicWindowPlan, TlsVersions};

use super::{integer, invalid, optional_string, required_string, wrong_type};

mod inbound;
mod outbound;
#[cfg(test)]
mod tests;

pub use inbound::NativeNowhereInboundPlan;
pub use outbound::NativeNowhereOutboundPlan;
pub(super) use inbound::parse_inbound;
pub(super) use outbound::parse_outbound;

/// Mandatory ALPN token negotiated on all Nowhere TLS and QUIC connections.
pub const NOWHERE_ALPN: &str = "nw3";
/// Default QUIC idle timeout (`120` seconds) for Nowhere Portal and Vector endpoints.
pub const DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS: u32 = 120;
/// Minimum allowed `quic.maxIdleTimeoutSecs` (`4` seconds) on Nowhere endpoints.
pub const MIN_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS: u32 = 4;
/// Maximum allowed `quic.maxIdleTimeoutSecs` (`600` seconds) on Nowhere endpoints.
pub const MAX_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS: u32 = 600;
/// Default QUIC keep-alive interval (`15` seconds) on Nowhere Vector outbounds.
pub const DEFAULT_NOWHERE_QUIC_KEEP_ALIVE_SECS: u32 = 15;
/// Default `quic.maxIncomingStreams` (`1024`) on Nowhere Portal inbounds.
pub const DEFAULT_NOWHERE_QUIC_MAX_INCOMING_STREAMS: u32 = 1024;
/// Minimum allowed `quic.maxIncomingStreams` (`8`) on Nowhere Portal inbounds.
pub const MIN_NOWHERE_QUIC_MAX_INCOMING_STREAMS: u32 = 8;
/// Default per-connection upper-layer NW3 QUIC UDP queue and reassembly budget (`1 MiB`).
pub const DEFAULT_NOWHERE_UDP_QUEUE_BYTES: u64 = 1_048_576;
/// Minimum allowed `quic.udpQueueBytes` (`64 KiB`).
pub const MIN_NOWHERE_UDP_QUEUE_BYTES: u64 = 65_536;
/// Maximum allowed `quic.udpQueueBytes` (`64 MiB`).
pub const MAX_NOWHERE_UDP_QUEUE_BYTES: u64 = 67_108_864;

const DEFAULT_IDLE_TIMEOUT_NZ: NonZeroU32 =
    NonZeroU32::MIN.saturating_add(DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS - 1);

/// Underlying transport carrier selected for a Nowhere connection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NowhereCarrier {
    Tls,
    Quic,
}

impl NowhereCarrier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Quic => "quic",
        }
    }
}

/// Morph byte-range masking grade below TLS or QUIC.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NowhereMorphGrade {
    #[default]
    Core,
    Full,
}

impl NowhereMorphGrade {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Full => "full",
        }
    }
}

/// Morph stream cipher algorithm below TLS or QUIC.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NowhereMorphCipher {
    #[default]
    Aes128Ctr,
    ChaCha20Ietf,
}

impl NowhereMorphCipher {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Ctr => "aes-128-ctr",
            Self::ChaCha20Ietf => "chacha20-ietf",
        }
    }
}

/// Sender-side Morph Prelude random byte distribution policy.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum NowhereMorphPrelude {
    #[default]
    Fade,
    Low7,
    Full8,
}

impl NowhereMorphPrelude {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fade => "fade",
            Self::Low7 => "low7",
            Self::Full8 => "full8",
        }
    }
}

/// Validated inbound `settings.morph` configuration (`prelude` is sender-only and forbidden).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NowhereInboundMorphPlan {
    pub enabled: bool,
    pub grade: NowhereMorphGrade,
    pub cipher: NowhereMorphCipher,
}

impl Default for NowhereInboundMorphPlan {
    fn default() -> Self {
        Self {
            enabled: true,
            grade: NowhereMorphGrade::Core,
            cipher: NowhereMorphCipher::Aes128Ctr,
        }
    }
}

/// Validated outbound `settings.morph` configuration including sender `prelude` distribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NowhereOutboundMorphPlan {
    pub enabled: bool,
    pub grade: NowhereMorphGrade,
    pub cipher: NowhereMorphCipher,
    pub prelude: NowhereMorphPrelude,
}

impl Default for NowhereOutboundMorphPlan {
    fn default() -> Self {
        Self {
            enabled: true,
            grade: NowhereMorphGrade::Core,
            cipher: NowhereMorphCipher::Aes128Ctr,
            prelude: NowhereMorphPrelude::Fade,
        }
    }
}

/// Validated `settings.quic` sub-object on a QUIC-capable Nowhere Portal inbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NowhereInboundQuicPlan {
    pub max_idle_timeout_secs: NonZeroU32,
    pub max_incoming_streams: u32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub disable_stateless_reset: bool,
    pub gso: bool,
    pub udp_queue_bytes: u64,
}

impl NowhereInboundQuicPlan {
    pub(super) const fn default_for(gso: bool, udp_relay: bool) -> Self {
        Self {
            max_idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_NZ,
            max_incoming_streams: DEFAULT_NOWHERE_QUIC_MAX_INCOMING_STREAMS,
            windows: NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 0,
                max_stream_receive_window_bytes: 0,
                init_conn_receive_window_bytes: 0,
                max_conn_receive_window_bytes: 0,
            },
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            disable_stateless_reset: false,
            gso,
            udp_queue_bytes: if udp_relay {
                DEFAULT_NOWHERE_UDP_QUEUE_BYTES
            } else {
                0
            },
        }
    }
}

/// Validated `settings.quic` sub-object on a QUIC Nowhere Vector outbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NowhereOutboundQuicPlan {
    pub max_idle_timeout_secs: NonZeroU32,
    pub configured_keep_alive_secs: Option<u32>,
    pub max_open_streams: u32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub gso: bool,
    pub udp_queue_bytes: u64,
}

impl NowhereOutboundQuicPlan {
    #[must_use]
    pub fn keep_alive_secs(self) -> u32 {
        self.configured_keep_alive_secs.unwrap_or_else(|| {
            DEFAULT_NOWHERE_QUIC_KEEP_ALIVE_SECS.min((self.max_idle_timeout_secs.get() / 3).max(1))
        })
    }

    pub(super) const fn default_for(gso: bool, udp_relay: bool) -> Self {
        Self {
            max_idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_NZ,
            configured_keep_alive_secs: None,
            max_open_streams: 0,
            windows: NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 0,
                max_stream_receive_window_bytes: 0,
                init_conn_receive_window_bytes: 0,
                max_conn_receive_window_bytes: 0,
            },
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            gso,
            udp_queue_bytes: if udp_relay {
                DEFAULT_NOWHERE_UDP_QUEUE_BYTES
            } else {
                0
            },
        }
    }
}

/// Seed remote `(address, port)` for a Nowhere Vector outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NowhereServerEndpoint {
    pub address: AddressPlan,
    pub port: u16,
}

/// Computes the canonical 12-hex Nowhere account identifier:
/// `nowhere:<first_12_lowercase_hex_of_SHA256("weneed-account-id:nowhere:" || key_ascii)>`.
#[must_use]
pub fn nowhere_account_id(key_ascii: &str) -> Box<str> {
    weneed_nowhere_wire::account_id_from_ascii(key_ascii.as_bytes()).into_boxed_str()
}

/// Derives the official Nowhere Morph TCP default handshake timeout from the 32-byte ASCII
/// `SharedKey` (`3000 + 100 * (BE64(HMAC-SHA256(key, "nowhere/handshake-timeout")[0..8]) % 271)` ms).
#[must_use]
pub fn nowhere_derived_handshake_timeout(key_ascii: &[u8; 32]) -> Duration {
    weneed_nowhere_wire::derive_handshake_timeout_from_ascii(key_ascii)
}

pub(super) fn reject_forbidden_tunnel_fields(
    object: &mut JsonObject,
    role_name: &'static str,
) -> Result<(), ConfigError> {
    if object.take_exact("transport").is_some() {
        return Err(invalid(
            object.field_path("transport"),
            if role_name == "inbound" {
                "Nowhere inbound does not accept transport"
            } else {
                "Nowhere outbound does not accept transport"
            },
        ));
    }
    if object.take_exact("multiplex").is_some() {
        return Err(invalid(
            object.field_path("multiplex"),
            if role_name == "inbound" {
                "Nowhere inbound does not accept multiplex"
            } else {
                "Nowhere outbound does not accept multiplex"
            },
        ));
    }
    Ok(())
}

pub(super) struct ParsedNowhereKey {
    pub(super) text: Zeroizing<Box<str>>,
    pub(super) ascii: Zeroizing<[u8; 32]>,
}

pub(super) fn parse_nowhere_key(
    settings: &mut JsonObject,
) -> Result<ParsedNowhereKey, ConfigError> {
    let path = settings.field_path("key");
    let raw = Zeroizing::new(required_string(settings, "key")?);
    let shared_key = weneed_nowhere_wire::SharedKey::parse(&raw).map_err(|_| {
        invalid(
            path,
            "Nowhere key must be exactly 32 lowercase hexadecimal ASCII characters ([0-9a-f]{32})",
        )
    })?;
    let mut ascii = Zeroizing::new([0_u8; 32]);
    ascii.copy_from_slice(shared_key.as_ascii_bytes());
    let text = Zeroizing::new(shared_key.as_str().to_owned().into_boxed_str());
    Ok(ParsedNowhereKey { text, ascii })
}

pub(super) fn parse_morph_grade(
    morph: &mut JsonObject,
) -> Result<NowhereMorphGrade, ConfigError> {
    let path = morph.field_path("grade");
    match optional_string(morph, "grade")?.as_deref() {
        None | Some("core") => Ok(NowhereMorphGrade::Core),
        Some("full") => Ok(NowhereMorphGrade::Full),
        Some(_) => Err(invalid(path, "morph.grade must be \"core\" or \"full\"")),
    }
}

pub(super) fn parse_morph_cipher(
    morph: &mut JsonObject,
) -> Result<NowhereMorphCipher, ConfigError> {
    let path = morph.field_path("cipher");
    match optional_string(morph, "cipher")?.as_deref() {
        None | Some("aes-128-ctr") => Ok(NowhereMorphCipher::Aes128Ctr),
        Some("chacha20-ietf") => Ok(NowhereMorphCipher::ChaCha20Ietf),
        Some(_) => Err(invalid(
            path,
            "morph.cipher must be \"aes-128-ctr\" or \"chacha20-ietf\"",
        )),
    }
}

pub(super) fn emit_morph_disabled_warning(path: String, warnings: &mut Vec<ConfigWarning>) {
    warnings.push(ConfigWarning {
        path,
        message: "disabling Nowhere Morph exposes plaintext ALPN \"nw3\" in TLS ClientHello / QUIC Initial".into(),
    });
}

pub(super) fn parse_nowhere_alpn(
    settings: &mut JsonObject,
) -> Result<Box<[Box<str>]>, ConfigError> {
    let path = settings.field_path("alpn");
    match settings.take_exact("alpn") {
        None => Ok(Box::new([Box::from(NOWHERE_ALPN)])),
        Some(Value::Array(items)) => {
            if items.len() == 1 && items[0].as_str() == Some(NOWHERE_ALPN) {
                Ok(Box::new([Box::from(NOWHERE_ALPN)]))
            } else {
                Err(invalid(path, "Nowhere TLS ALPN must be [\"nw3\"]"))
            }
        }
        Some(_) => Err(wrong_type(path, "array")),
    }
}

pub(super) fn parse_nowhere_tls13_versions(
    settings: &mut JsonObject,
) -> Result<(TlsVersions, bool), ConfigError> {
    let min_path = settings.field_path("minVersion");
    let min_ver = optional_string(settings, "minVersion")?;
    let min_explicit = min_ver.is_some();
    match min_ver.as_deref() {
        None | Some("1.3") => {}
        Some("1.2") => {
            return Err(invalid(min_path, "Nowhere requires TLS 1.3 only"));
        }
        Some(_) => {
            return Err(invalid(min_path, "supported TLS version for Nowhere is \"1.3\""));
        }
    }
    let max_path = settings.field_path("maxVersion");
    match optional_string(settings, "maxVersion")?.as_deref() {
        None | Some("1.3") => {}
        Some("1.2") => {
            return Err(invalid(max_path, "Nowhere requires TLS 1.3 only"));
        }
        Some(_) => {
            return Err(invalid(max_path, "supported TLS version for Nowhere is \"1.3\""));
        }
    }
    Ok((TlsVersions::Tls13, min_explicit))
}

pub(super) fn reject_nowhere_ktls(settings: &mut JsonObject) -> Result<(), ConfigError> {
    if settings.take_exact("ktls").is_some() {
        return Err(invalid(
            settings.field_path("ktls"),
            "ktls is not supported on Nowhere connections",
        ));
    }
    Ok(())
}

pub(super) fn parse_nowhere_idle_timeout(quic: &mut JsonObject) -> Result<NonZeroU32, ConfigError> {
    let path = quic.field_path("maxIdleTimeoutSecs");
    let secs = match quic.take_exact("maxIdleTimeoutSecs") {
        None => DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS,
        Some(val) => u32::try_from(integer(&path, &val)?).map_err(|_| {
            invalid(&path, "maxIdleTimeoutSecs must be in 4..=600")
        })?,
    };
    if !(MIN_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS..=MAX_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS)
        .contains(&secs)
    {
        return Err(invalid(&path, "maxIdleTimeoutSecs must be in 4..=600"));
    }
    NonZeroU32::new(secs).ok_or_else(|| invalid(path, "maxIdleTimeoutSecs must be in 4..=600"))
}

pub(super) fn parse_udp_queue_bytes(
    quic: &mut JsonObject,
    udp_relay: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<u64, ConfigError> {
    let path = quic.field_path("udpQueueBytes");
    let Some(val) = quic.take_exact("udpQueueBytes") else {
        return Ok(if udp_relay {
            DEFAULT_NOWHERE_UDP_QUEUE_BYTES
        } else {
            0
        });
    };
    let bytes = integer(&path, &val)?;
    if !(MIN_NOWHERE_UDP_QUEUE_BYTES..=MAX_NOWHERE_UDP_QUEUE_BYTES).contains(&bytes) {
        return Err(invalid(
            &path,
            "udpQueueBytes must be in 65536..=67108864 (64 KiB..=64 MiB)",
        ));
    }
    if !udp_relay {
        warnings.push(ConfigWarning {
            path,
            message: "quic.udpQueueBytes has no effect when udpRelay is false; ignoring from QUIC memory reservation".into(),
        });
        return Ok(0);
    }
    Ok(bytes)
}
