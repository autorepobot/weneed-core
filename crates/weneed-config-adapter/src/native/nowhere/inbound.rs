// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portal inbound parser and validated plan for `inbound[].protocol = "nowhere"`.

use std::fmt;
use std::time::Duration;

use serde_json::Value;
use weneed_routing_core::Network;
use zeroize::Zeroizing;

use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, NativeQuicCongestion, NativeQuicGeneralPlan, NativeTunUdpNatPlan,
    RawTlsOptions, RawTlsServerPlan, StreamPlan, StreamSecurityPlan,
};

use super::super::certificates::Certificates;
use super::super::connection_policy::{DEFAULT_HANDSHAKE_TIMEOUT_SECS, take_positive_timeout};
use super::super::quic::{
    parse_congestion, parse_initial_packet_size, parse_node_gso, parse_windows,
};
use super::super::rules::{array_entries, string};
use super::super::security::{parse_server_tls_common_extras, server_entries};
use super::super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required_string,
    take_object,
};
use super::{
    DEFAULT_NOWHERE_QUIC_MAX_INCOMING_STREAMS, MIN_NOWHERE_QUIC_MAX_INCOMING_STREAMS,
    NowhereCarrier, NowhereInboundMorphPlan, NowhereInboundQuicPlan, emit_morph_disabled_warning,
    nowhere_account_id, nowhere_derived_handshake_timeout, parse_morph_cipher, parse_morph_grade,
    parse_nowhere_alpn, parse_nowhere_idle_timeout, parse_nowhere_key,
    parse_nowhere_tls13_versions, parse_udp_queue_bytes, reject_forbidden_tunnel_fields,
    reject_nowhere_ktls,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EgressRegistrationGate {
    Disabled,
    Enabled,
}

/// Validated `inbound[].protocol = "nowhere"` (Portal) configuration plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeNowhereInboundPlan {
    carriers: Box<[NowhereCarrier]>,
    key_str: Zeroizing<Box<str>>,
    key_ascii: Zeroizing<[u8; 32]>,
    account_id: Box<str>,
    name: Box<str>,
    tcp_relay: bool,
    udp_relay: bool,
    udp_nat: NativeTunUdpNatPlan,
    morph: NowhereInboundMorphPlan,
    congestion: Option<NativeQuicCongestion>,
    quic: Option<NowhereInboundQuicPlan>,
    tls: RawTlsServerPlan,
    handshake_timeout_secs: Option<u64>,
    derived_morph_tcp_handshake_timeout: Duration,
    tcp_handshake_timeout: Duration,
    quic_handshake_timeout: Duration,
    uses_derived_tcp_handshake_timeout: bool,
    egress_registration: EgressRegistrationGate,
}

impl fmt::Debug for NativeNowhereInboundPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeNowhereInboundPlan")
            .field("carriers", &self.carriers)
            .field("key", &"[REDACTED]")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_nat", &self.udp_nat)
            .field("morph", &self.morph)
            .field("congestion", &self.congestion)
            .field("quic", &self.quic)
            .field("tls", &self.tls)
            .field("handshake_timeout_secs", &self.handshake_timeout_secs)
            .field("tcp_handshake_timeout", &self.tcp_handshake_timeout)
            .field("quic_handshake_timeout", &self.quic_handshake_timeout)
            .field(
                "uses_derived_tcp_handshake_timeout",
                &self.uses_derived_tcp_handshake_timeout,
            )
            .field(
                "allows_egress_registration",
                &self.allows_egress_registration(),
            )
            .finish_non_exhaustive()
    }
}

impl NativeNowhereInboundPlan {
    /// Enabled physical carriers (`["tls"]`, `["quic"]`, or `["tls", "quic"]`).
    #[must_use]
    pub fn carriers(&self) -> &[NowhereCarrier] {
        &self.carriers
    }

    /// Reports whether the TLS/TCP carrier is enabled on this Portal inbound.
    #[must_use]
    pub fn has_tls_carrier(&self) -> bool {
        self.carriers.contains(&NowhereCarrier::Tls)
    }

    /// Reports whether the QUIC/UDP carrier is enabled on this Portal inbound.
    #[must_use]
    pub fn has_quic_carrier(&self) -> bool {
        self.carriers.contains(&NowhereCarrier::Quic)
    }

    /// Exact L4 listener networks required by the configured `carriers` set.
    #[must_use]
    pub fn listener_networks(&self) -> &'static [Network] {
        match (self.has_tls_carrier(), self.has_quic_carrier()) {
            (true, true) => &[Network::Tcp, Network::Udp],
            (true, false) => &[Network::Tcp],
            (false, true) => &[Network::Udp],
            (false, false) => &[],
        }
    }

    /// Returns the 32-character lowercase hexadecimal ASCII shared key string.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key_str
    }

    /// Returns the 32 raw ASCII shared key bytes used directly as NW3 KDF input.
    #[must_use]
    pub fn key_ascii(&self) -> &[u8; 32] {
        &self.key_ascii
    }

    /// Alias for [`Self::key_ascii`] returning the 32-byte ASCII key buffer.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key_ascii
    }

    /// Stable derived account ID (`nowhere:<12-hex>`).
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Optional display name for the single shared-key account.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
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
    pub const fn udp_nat(&self) -> NativeTunUdpNatPlan {
        self.udp_nat
    }

    #[must_use]
    pub const fn morph(&self) -> NowhereInboundMorphPlan {
        self.morph
    }

    #[must_use]
    pub const fn congestion(&self) -> Option<NativeQuicCongestion> {
        self.congestion
    }

    #[must_use]
    pub const fn quic(&self) -> Option<&NowhereInboundQuicPlan> {
        self.quic.as_ref()
    }

    /// Upper-layer NW3 QUIC UDP queue and fragment-reassembly budget (`0` when `!udpRelay` or TLS-only).
    #[must_use]
    pub const fn effective_udp_queue_bytes(&self) -> u64 {
        match &self.quic {
            Some(quic) if self.udp_relay => quic.udp_queue_bytes,
            _ => 0,
        }
    }

    #[must_use]
    pub const fn tls(&self) -> &RawTlsServerPlan {
        &self.tls
    }

    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }

    /// Key-derived Morph TCP default handshake timeout (`3.0s..=30.0s`, 100ms step).
    #[must_use]
    pub const fn derived_morph_tcp_handshake_timeout(&self) -> Duration {
        self.derived_morph_tcp_handshake_timeout
    }

    /// Effective TCP handshake timeout after applying `security.handshakeTimeoutSecs`
    /// > explicit `policy.handshakeTimeoutSecs` > (derived if `morph.enabled`, else `10s`).
    #[must_use]
    pub const fn tcp_handshake_timeout(&self) -> Duration {
        self.tcp_handshake_timeout
    }

    /// Effective QUIC handshake timeout (`security.handshakeTimeoutSecs` > explicit `policy` > `10s`).
    #[must_use]
    pub const fn quic_handshake_timeout(&self) -> Duration {
        self.quic_handshake_timeout
    }

    /// Reports whether [`Self::tcp_handshake_timeout`] uses the key-derived Morph TCP timeout.
    #[must_use]
    pub const fn uses_derived_tcp_handshake_timeout(&self) -> bool {
        self.uses_derived_tcp_handshake_timeout
    }

    /// Reports whether this Portal inbound is bound by a `nowhereEgress` outbound
    /// and therefore accepts `egress-authentication` role registrations.
    #[must_use]
    pub const fn allows_egress_registration(&self) -> bool {
        matches!(self.egress_registration, EgressRegistrationGate::Enabled)
    }

    pub(in crate::native) fn set_allows_egress_registration(&mut self, allowed: bool) {
        self.egress_registration = if allowed {
            EgressRegistrationGate::Enabled
        } else {
            EgressRegistrationGate::Disabled
        };
    }
}

pub(in crate::native) fn parse_inbound(
    inbound: &mut JsonObject,
    explicit_policy_handshake_secs: Option<u64>,
    ctx: &mut super::super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<(NativeNowhereInboundPlan, StreamPlan, Option<u64>), ConfigError> {
    reject_forbidden_tunnel_fields(inbound, "inbound")?;
    let mut settings =
        take_object(inbound, "settings")?.ok_or_else(|| missing(inbound, "settings"))?;

    let carriers = parse_inbound_carriers(&mut settings)?;
    let has_tls = carriers.contains(&NowhereCarrier::Tls);
    let has_quic = carriers.contains(&NowhereCarrier::Quic);

    let parsed_key = parse_nowhere_key(&mut settings)?;
    let key_str = parsed_key.text;
    let key_ascii = parsed_key.ascii;
    let account_id = nowhere_account_id(&key_str);

    let name_path = settings.field_path("name");
    let name = optional_string(&mut settings, "name")?.unwrap_or_default();
    if name.contains('\0') {
        return Err(invalid(name_path, "Nowhere account name cannot contain NUL bytes"));
    }

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "Nowhere inbound cannot disable both tcpRelay and udpRelay",
        ));
    }

    let udp_nat = super::super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "nowhere settings.udpNat is ignored when udpRelay is false",
        ctx.default_udp_nat,
        ctx.warnings,
    )?;

    let morph = parse_inbound_morph(&mut settings, ctx.warnings)?;

    let (congestion, quic) = if has_quic {
        let cong = take_object(&mut settings, "congestion")?
            .map(|obj| parse_congestion(obj, false))
            .transpose()?
            .unwrap_or_default();
        let quic_plan = match take_object(&mut settings, "quic")? {
            Some(obj) => {
                parse_inbound_quic(obj, udp_relay, ctx.limits, ctx.general_quic, ctx.warnings)?
            }
            None => NowhereInboundQuicPlan::default_for(ctx.general_quic.gso, udp_relay),
        };
        (Some(cong), Some(quic_plan))
    } else {
        if settings.take_exact("congestion").is_some() {
            return Err(invalid(
                settings.field_path("congestion"),
                "congestion is only allowed when Nowhere carriers includes \"quic\"",
            ));
        }
        if settings.take_exact("quic").is_some() {
            return Err(invalid(
                settings.field_path("quic"),
                "quic settings are only allowed when Nowhere carriers includes \"quic\"",
            ));
        }
        (None, None)
    };
    settings.finish()?;

    let (tls, stream, handshake_timeout_secs) = parse_inbound_tls(
        inbound,
        has_tls,
        morph.enabled,
        ctx.certificates,
        ctx.warnings,
    )?;

    let derived = nowhere_derived_handshake_timeout(&key_ascii);
    let explicit_override = handshake_timeout_secs
        .or(explicit_policy_handshake_secs)
        .map(|s| Duration::from_secs(s.max(1)));
    let uses_derived = has_tls && morph.enabled && explicit_override.is_none();
    let tcp_handshake_timeout = explicit_override.unwrap_or_else(|| {
        if morph.enabled {
            derived
        } else {
            Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS)
        }
    });
    let quic_handshake_timeout =
        explicit_override.unwrap_or(Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS));

    Ok((
        NativeNowhereInboundPlan {
            carriers,
            key_str,
            key_ascii,
            account_id,
            name: name.into_boxed_str(),
            tcp_relay,
            udp_relay,
            udp_nat,
            morph,
            congestion,
            quic,
            tls,
            handshake_timeout_secs,
            derived_morph_tcp_handshake_timeout: derived,
            tcp_handshake_timeout,
            quic_handshake_timeout,
            uses_derived_tcp_handshake_timeout: uses_derived,
            egress_registration: EgressRegistrationGate::Disabled,
        },
        stream,
        handshake_timeout_secs,
    ))
}

fn parse_inbound_carriers(
    settings: &mut JsonObject,
) -> Result<Box<[NowhereCarrier]>, ConfigError> {
    let path = settings.field_path("carriers");
    let Some(raw) = settings.take_exact("carriers") else {
        return Ok(Box::new([NowhereCarrier::Tls, NowhereCarrier::Quic]));
    };
    if matches!(&raw, Value::Array(items) if items.is_empty()) {
        return Err(invalid(&path, "carriers must be a non-empty array"));
    }
    let mut seen_tls = false;
    let mut seen_quic = false;
    let parsed = array_entries(raw, &path, |entry, ep| {
        match string(entry, ep)?.as_str() {
            "tls" => {
                if seen_tls {
                    return Err(invalid(ep, "duplicate \"tls\" entry in carriers"));
                }
                seen_tls = true;
                Ok(NowhereCarrier::Tls)
            }
            "quic" => {
                if seen_quic {
                    return Err(invalid(ep, "duplicate \"quic\" entry in carriers"));
                }
                seen_quic = true;
                Ok(NowhereCarrier::Quic)
            }
            _ => Err(invalid(ep, "carriers entries must be \"tls\" or \"quic\"")),
        }
    })?;
    Ok(parsed)
}

fn parse_inbound_morph(
    settings: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NowhereInboundMorphPlan, ConfigError> {
    let Some(mut morph) = take_object(settings, "morph")? else {
        return Ok(NowhereInboundMorphPlan::default());
    };
    if morph.take_exact("prelude").is_some() {
        return Err(invalid(
            morph.field_path("prelude"),
            "morph.prelude is sender-only and forbidden on Nowhere inbound",
        ));
    }
    let enabled = optional_bool(&mut morph, "enabled")?.unwrap_or(true);
    if !enabled {
        for forbidden in ["grade", "cipher"] {
            if morph.take_exact(forbidden).is_some() {
                return Err(invalid(
                    morph.field_path(forbidden),
                    "morph.grade and morph.cipher are forbidden when morph.enabled is false",
                ));
            }
        }
        let warn_path = morph.path().to_owned();
        morph.finish()?;
        emit_morph_disabled_warning(warn_path, warnings);
        return Ok(NowhereInboundMorphPlan {
            enabled: false,
            grade: NowhereMorphGrade::Core,
            cipher: NowhereMorphCipher::Aes128Ctr,
        });
    }
    let grade = parse_morph_grade(&mut morph)?;
    let cipher = parse_morph_cipher(&mut morph)?;
    morph.finish()?;
    Ok(NowhereInboundMorphPlan {
        enabled: true,
        grade,
        cipher,
    })
}

use super::{NowhereMorphCipher, NowhereMorphGrade};

fn parse_inbound_quic(
    mut quic: JsonObject,
    udp_relay: bool,
    limits: GeneralLimits,
    general_quic: NativeQuicGeneralPlan,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NowhereInboundQuicPlan, ConfigError> {
    let max_idle_timeout_secs = parse_nowhere_idle_timeout(&mut quic)?;
    let streams_path = quic.field_path("maxIncomingStreams");
    let max_incoming_streams = match quic.take_exact("maxIncomingStreams") {
        None => DEFAULT_NOWHERE_QUIC_MAX_INCOMING_STREAMS,
        Some(val) => u32::try_from(integer(&streams_path, &val)?)
            .ok()
            .filter(|&n| n >= MIN_NOWHERE_QUIC_MAX_INCOMING_STREAMS)
            .ok_or_else(|| invalid(streams_path, "maxIncomingStreams must be at least 8"))?,
    };
    let windows = parse_windows(&mut quic, limits.quic)?;
    let initial_packet_size_bytes = parse_initial_packet_size(&mut quic)?;
    let disable_path_mtu_discovery =
        optional_bool(&mut quic, "disablePathMtuDiscovery")?.unwrap_or(false);
    let disable_stateless_reset =
        optional_bool(&mut quic, "disableStatelessReset")?.unwrap_or(false);
    let gso = parse_node_gso(&mut quic, general_quic)?;
    let udp_queue_bytes = parse_udp_queue_bytes(&mut quic, udp_relay, warnings)?;
    quic.finish()?;
    Ok(NowhereInboundQuicPlan {
        max_idle_timeout_secs,
        max_incoming_streams,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        disable_stateless_reset,
        gso,
        udp_queue_bytes,
    })
}

fn parse_inbound_tls(
    inbound: &mut JsonObject,
    has_tls_carrier: bool,
    morph_enabled: bool,
    certificates: &mut Certificates<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(RawTlsServerPlan, StreamPlan, Option<u64>), ConfigError> {
    let mut security =
        take_object(inbound, "security")?.ok_or_else(|| missing(inbound, "security"))?;
    let handshake_timeout_secs = take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let type_path = security.field_path("type");
    let sec_type = required_string(&mut security, "type")?;
    let mut settings = take_object(&mut security, "settings")?
        .unwrap_or_else(|| empty_object(security.field_path("settings")));
    security.finish()?;
    if sec_type != "tls" {
        return Err(invalid(
            type_path,
            "Nowhere inbound requires security.type \"tls\"",
        ));
    }

    reject_nowhere_ktls(&mut settings)?;
    let alpn = parse_nowhere_alpn(&mut settings)?;
    let (mut versions, min_explicit) = parse_nowhere_tls13_versions(&mut settings)?;
    let session_tickets = optional_bool(&mut settings, "sessionTickets")?.unwrap_or(true);
    let server_extras = parse_server_tls_common_extras(
        &mut settings,
        &mut versions,
        min_explicit,
        !has_tls_carrier,
        certificates.directory(),
        warnings,
    )?;
    let client_auth =
        super::super::dns_client_auth::parse(&mut settings, certificates.directory(), warnings)?;
    let (entries, inplace_acme_tags) = server_entries(&mut settings, certificates)?;
    let settings_path = settings.path().to_owned();
    settings.finish()?;

    let effective_acme = if has_tls_carrier && !morph_enabled {
        inplace_acme_tags
    } else {
        Box::new([])
    };
    let tls_plan = crate::TlsPlan::native_server_entries(alpn, entries, effective_acme)
        .with_raw_options(RawTlsOptions {
            versions: crate::TlsVersions::Tls13,
            session_tickets,
        })
        .with_client_auth(client_auth);
    let tls_plan = server_extras.apply_to(tls_plan);
    let raw_server = tls_plan
        .raw_server()
        .cloned()
        .ok_or_else(|| invalid(settings_path, "compiled Nowhere server TLS plan missing"))?;
    let mut stream = StreamPlan::native(
        crate::stream::NativeTransport::Tcp(None),
        StreamSecurityPlan::Tls(tls_plan),
    );
    if let Some(secs) = handshake_timeout_secs {
        stream = stream.with_handshake_timeout_secs(Some(secs));
    }
    Ok((raw_server, stream, handshake_timeout_secs))
}
