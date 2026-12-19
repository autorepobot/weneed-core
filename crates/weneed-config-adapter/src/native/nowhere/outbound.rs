// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Vector outbound parser and validated plan for `outbound[].protocol = "nowhere"`.

use std::fmt;
use std::time::Duration;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::config::GeneralLimits;
use crate::fingerprint::parse_native_browser_fingerprint;
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::{
    AddressPlan, BrowserFingerprint, ConfigError, ConfigWarning, NativeQuicCongestion,
    NativeQuicGeneralPlan, NativeQuicHoppingPlan, OutboundServerEndpointPlan, RawTlsClientPlan,
    RawTlsOptions, RemoteTlsTrustExpr, ServerDiscoveryPlan, StreamPlan, StreamSecurityPlan,
    TlsPlan, TlsVersions, UdpAssociationMode,
};

use super::super::certificates::Certificates;
use super::super::connection_policy::{DEFAULT_HANDSHAKE_TIMEOUT_SECS, take_positive_timeout};
use super::super::dns::DnsReferences;
use super::super::quic::{
    parse_congestion, parse_hopping, parse_initial_packet_size, parse_node_gso, parse_windows,
    peek_hopping_value,
};
use super::super::security::{
    ClientEchContext, ClientEchFlags, ClientVerificationOptions, parse_client_ech,
    parse_client_hello_overrides, parse_client_verification_fields, parse_key_log_file,
    validate_and_finalize_client_hello_overrides, validate_and_warn_fingerprint_override,
};
use super::super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required_string,
    take_object,
};
use super::{
    DEFAULT_NOWHERE_QUIC_KEEP_ALIVE_SECS, NowhereCarrier, NowhereMorphCipher, NowhereMorphGrade,
    NowhereMorphPrelude, NowhereOutboundMorphPlan, NowhereOutboundQuicPlan, NowhereServerEndpoint,
    emit_morph_disabled_warning, parse_morph_cipher, parse_morph_grade, parse_nowhere_alpn,
    parse_nowhere_idle_timeout, parse_nowhere_key, parse_nowhere_tls13_versions,
    parse_udp_queue_bytes, reject_forbidden_tunnel_fields, reject_nowhere_ktls,
};

#[derive(Clone, Eq, PartialEq)]
struct NativeNowhereOutboundInner {
    carrier: NowhereCarrier,
    server: NowhereServerEndpoint,
    endpoint: OutboundServerEndpointPlan,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
    key_str: Zeroizing<Box<str>>,
    key_ascii: Zeroizing<[u8; 32]>,
    tcp_relay: bool,
    udp_relay: bool,
    morph: NowhereOutboundMorphPlan,
    congestion: Option<NativeQuicCongestion>,
    hopping: Option<NativeQuicHoppingPlan>,
    quic: Option<NowhereOutboundQuicPlan>,
    tls: RawTlsClientPlan,
    handshake_timeout_secs: Option<u64>,
    handshake_timeout: Duration,
}

/// Validated `outbound[].protocol = "nowhere"` (Vector) configuration plan.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeNowhereOutboundPlan {
    udp_association_mode: UdpAssociationMode,
    inner: Box<NativeNowhereOutboundInner>,
}

impl fmt::Debug for NativeNowhereOutboundPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeNowhereOutboundPlan")
            .field("carrier", &self.inner.carrier)
            .field("server", &self.inner.server)
            .field("key", &"[REDACTED]")
            .field("tcp_relay", &self.inner.tcp_relay)
            .field("udp_relay", &self.inner.udp_relay)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("morph", &self.inner.morph)
            .field("congestion", &self.inner.congestion)
            .field("hopping", &self.inner.hopping)
            .field("quic", &self.inner.quic)
            .field("tls", &self.inner.tls)
            .field("handshake_timeout_secs", &self.inner.handshake_timeout_secs)
            .field("handshake_timeout", &self.inner.handshake_timeout)
            .field("domain_resolver", &self.inner.domain_resolver)
            .field("dial_sources", &self.inner.dial_sources)
            .finish_non_exhaustive()
    }
}

impl NativeNowhereOutboundPlan {
    #[must_use]
    pub const fn carrier(&self) -> NowhereCarrier {
        self.inner.carrier
    }

    #[must_use]
    pub const fn server(&self) -> &NowhereServerEndpoint {
        &self.inner.server
    }

    #[must_use]
    pub const fn endpoint(&self) -> &OutboundServerEndpointPlan {
        &self.inner.endpoint
    }

    #[must_use]
    pub fn direct_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        match &self.inner.hopping {
            Some(h) if !h.ips.is_empty() || !h.ports.is_empty() => None,
            _ => Some((&self.inner.server.address, self.inner.server.port)),
        }
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&ServerDiscoveryPlan> {
        self.inner.endpoint.discovery()
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.inner.domain_resolver
    }

    #[must_use]
    pub const fn dial_sources(&self) -> DirectDialSources {
        self.inner.dial_sources
    }

    /// Returns the 32-character lowercase hexadecimal ASCII shared key string.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.inner.key_str
    }

    /// Returns the 32 raw ASCII shared key bytes used directly as NW3 KDF input.
    #[must_use]
    pub fn key_ascii(&self) -> &[u8; 32] {
        &self.inner.key_ascii
    }

    /// Alias for [`Self::key_ascii`] returning the 32-byte ASCII key buffer.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.inner.key_ascii
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.inner.tcp_relay
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.inner.udp_relay
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub const fn morph(&self) -> NowhereOutboundMorphPlan {
        self.inner.morph
    }

    #[must_use]
    pub const fn congestion(&self) -> Option<NativeQuicCongestion> {
        self.inner.congestion
    }

    #[must_use]
    pub fn hopping(&self) -> Option<&NativeQuicHoppingPlan> {
        self.inner.hopping.as_ref()
    }

    #[must_use]
    pub fn quic(&self) -> Option<&NowhereOutboundQuicPlan> {
        self.inner.quic.as_ref()
    }

    /// Upper-layer NW3 QUIC UDP queue and fragment-reassembly budget (`0` when `!udpRelay` or TLS).
    #[must_use]
    pub fn effective_udp_queue_bytes(&self) -> u64 {
        match (self.inner.carrier, &self.inner.quic) {
            (NowhereCarrier::Quic, Some(quic)) if self.inner.udp_relay => quic.udp_queue_bytes,
            _ => 0,
        }
    }

    #[must_use]
    pub const fn tls(&self) -> &RawTlsClientPlan {
        &self.inner.tls
    }

    #[must_use]
    pub fn session_tickets(&self) -> bool {
        self.inner.tls.options().session_tickets
    }

    #[must_use]
    pub fn disable_sni(&self) -> bool {
        self.inner.tls.disable_sni()
    }

    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.inner.handshake_timeout_secs
    }

    /// Effective outbound handshake timeout (`security.handshakeTimeoutSecs` > explicit `policy` > `10s`).
    #[must_use]
    pub const fn handshake_timeout(&self) -> Duration {
        self.inner.handshake_timeout
    }

    pub(in crate::native) fn resolve_policy_handshake_timeout(
        &mut self,
        explicit_policy_handshake_secs: Option<u64>,
    ) {
        if self.inner.handshake_timeout_secs.is_none()
            && let Some(secs) = explicit_policy_handshake_secs
        {
            self.inner.handshake_timeout = Duration::from_secs(secs.max(1));
        }
    }
}

pub(in crate::native) fn parse_outbound(
    object: &mut JsonObject,
    is_egress_bound: bool,
    ctx: &mut super::super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<(NativeNowhereOutboundPlan, StreamPlan), ConfigError> {
    reject_forbidden_tunnel_fields(object, "outbound")?;
    let mut settings =
        take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;

    let carrier_path = settings.field_path("carrier");
    let carrier = match required_string(&mut settings, "carrier")?.as_str() {
        "tls" => NowhereCarrier::Tls,
        "quic" => NowhereCarrier::Quic,
        _ => {
            return Err(invalid(
                carrier_path,
                "Nowhere outbound carrier must be \"tls\" or \"quic\"",
            ));
        }
    };

    if carrier == NowhereCarrier::Tls {
        reject_quic_only_outbound_fields(&mut settings)?;
    }

    let hopping_path = settings.field_path("hopping");
    let hopping_preview = (carrier == NowhereCarrier::Quic)
        .then(|| settings.get_exact("hopping").cloned())
        .flatten();
    let (server, endpoint) =
        parse_outbound_endpoint(object, hopping_preview.as_ref(), &hopping_path)?;
    let has_hopping_ips = hopping_preview
        .as_ref()
        .and_then(|v| v.get("ips"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    let parsed_key = parse_nowhere_key(&mut settings)?;
    let key_str = parsed_key.text;
    let key_ascii = parsed_key.ascii;
    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "Nowhere outbound cannot disable both tcpRelay and udpRelay",
        ));
    }
    let udp_association_mode =
        super::super::tun::parse_udp_association_mode_with_reverse_warning(
            &mut settings,
            udp_relay,
            None,
            is_egress_bound.then_some(
                "udpAssociationMode is ignored on nowhere outbounds bound by nowhereEgress",
            ),
            ctx.warnings,
        )?;
    let morph = parse_outbound_morph(&mut settings, ctx.warnings)?;

    let (congestion, hopping, quic) = if carrier == NowhereCarrier::Quic {
        let cong = take_object(&mut settings, "congestion")?
            .map(|obj| parse_congestion(obj, false))
            .transpose()?
            .unwrap_or_default();
        let hop = take_object(&mut settings, "hopping")?
            .map(|obj| parse_hopping(obj, Some(ctx.dial_sources)))
            .transpose()?;
        let quic_plan = match take_object(&mut settings, "quic")? {
            Some(obj) => {
                parse_outbound_quic(obj, udp_relay, ctx.limits, ctx.general_quic, ctx.warnings)?
            }
            None => NowhereOutboundQuicPlan::default_for(ctx.general_quic.gso, udp_relay),
        };
        (Some(cong), hop, Some(quic_plan))
    } else {
        (None, None, None)
    };
    settings.finish()?;

    let (tls, stream, handshake_timeout_secs) = parse_outbound_tls(
        object,
        &OutboundTlsContext {
            carrier,
            server: &server,
            has_hopping_ips,
            morph_enabled: morph.enabled,
            default_fingerprint: ctx.default_fingerprint,
            has_detour: ctx.has_detour,
        },
        ctx.certificates,
        ctx.dns,
        ctx.warnings,
    )?;
    let handshake_timeout = Duration::from_secs(
        handshake_timeout_secs
            .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT_SECS)
            .max(1),
    );

    Ok((
        NativeNowhereOutboundPlan {
            udp_association_mode,
            inner: Box::new(NativeNowhereOutboundInner {
                carrier,
                server,
                endpoint,
                domain_resolver: ctx.domain_resolver,
                dial_sources: ctx.dial_sources,
                key_str,
                key_ascii,
                tcp_relay,
                udp_relay,
                morph,
                congestion,
                hopping,
                quic,
                tls,
                handshake_timeout_secs,
                handshake_timeout,
            }),
        },
        stream,
    ))
}

fn reject_quic_only_outbound_fields(settings: &mut JsonObject) -> Result<(), ConfigError> {
    for (field, msg) in [
        (
            "congestion",
            "congestion is only allowed when Nowhere carrier is \"quic\"",
        ),
        (
            "hopping",
            "hopping is only allowed when Nowhere carrier is \"quic\"",
        ),
        (
            "quic",
            "quic settings are only allowed when Nowhere carrier is \"quic\"",
        ),
    ] {
        if settings.take_exact(field).is_some() {
            return Err(invalid(settings.field_path(field), msg));
        }
    }
    Ok(())
}

fn parse_outbound_endpoint(
    object: &mut JsonObject,
    hopping_val: Option<&Value>,
    hopping_path: &str,
) -> Result<(NowhereServerEndpoint, OutboundServerEndpointPlan), ConfigError> {
    let peek = hopping_val
        .map(|val| peek_hopping_value(val, hopping_path.to_owned()))
        .transpose()?;
    let parsed = super::super::server_plan::parse_outbound_server_endpoint(
        object,
        false,
        "Nowhere outbound does not support server.unixPath",
        peek.as_ref(),
        crate::TunHostPlatform::Linux,
    )?;
    let server = match &parsed.endpoint {
        OutboundServerEndpointPlan::Tcp { address, port, .. } => NowhereServerEndpoint {
            address: address.clone(),
            port: *port,
        },
        OutboundServerEndpointPlan::Unix { .. } => {
            return Err(invalid(
                object.field_path("server"),
                "Nowhere outbound does not support server.unixPath",
            ));
        }
    };
    Ok((server, parsed.endpoint))
}

fn parse_outbound_morph(
    settings: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NowhereOutboundMorphPlan, ConfigError> {
    let Some(mut morph) = take_object(settings, "morph")? else {
        return Ok(NowhereOutboundMorphPlan::default());
    };
    let enabled = optional_bool(&mut morph, "enabled")?.unwrap_or(true);
    if !enabled {
        for forbidden in ["grade", "cipher", "prelude"] {
            if morph.take_exact(forbidden).is_some() {
                return Err(invalid(
                    morph.field_path(forbidden),
                    "morph.grade, morph.cipher, and morph.prelude are forbidden when morph.enabled is false",
                ));
            }
        }
        let warn_path = morph.path().to_owned();
        morph.finish()?;
        emit_morph_disabled_warning(warn_path, warnings);
        return Ok(NowhereOutboundMorphPlan {
            enabled: false,
            grade: NowhereMorphGrade::Core,
            cipher: NowhereMorphCipher::Aes128Ctr,
            prelude: NowhereMorphPrelude::Fade,
        });
    }
    let grade = parse_morph_grade(&mut morph)?;
    let cipher = parse_morph_cipher(&mut morph)?;
    let prelude_path = morph.field_path("prelude");
    let prelude = match optional_string(&mut morph, "prelude")?.as_deref() {
        None | Some("fade") => NowhereMorphPrelude::Fade,
        Some("low7") => NowhereMorphPrelude::Low7,
        Some("full8") => NowhereMorphPrelude::Full8,
        Some(_) => {
            return Err(invalid(
                prelude_path,
                "morph.prelude must be \"fade\", \"low7\", or \"full8\"",
            ));
        }
    };
    morph.finish()?;
    Ok(NowhereOutboundMorphPlan {
        enabled: true,
        grade,
        cipher,
        prelude,
    })
}

fn parse_outbound_quic(
    mut quic: JsonObject,
    udp_relay: bool,
    limits: GeneralLimits,
    general_quic: NativeQuicGeneralPlan,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NowhereOutboundQuicPlan, ConfigError> {
    let max_idle_timeout_secs = parse_nowhere_idle_timeout(&mut quic)?;
    let ka_path = quic.field_path("keepAliveSecs");
    let keep_alive_secs = match quic.take_exact("keepAliveSecs") {
        None => DEFAULT_NOWHERE_QUIC_KEEP_ALIVE_SECS,
        Some(val) => u32::try_from(integer(&ka_path, &val)?)
            .map_err(|_| invalid(&ka_path, "keepAliveSecs must be a non-negative integer"))?,
    };
    if keep_alive_secs > 0 && keep_alive_secs >= max_idle_timeout_secs.get() {
        return Err(invalid(
            &ka_path,
            "keepAliveSecs must be strictly less than quic.maxIdleTimeoutSecs",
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
    let udp_queue_bytes = parse_udp_queue_bytes(&mut quic, udp_relay, warnings)?;
    quic.finish()?;
    Ok(NowhereOutboundQuicPlan {
        max_idle_timeout_secs,
        keep_alive_secs,
        max_open_streams,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        gso,
        udp_queue_bytes,
    })
}

struct OutboundTlsContext<'a> {
    carrier: NowhereCarrier,
    server: &'a NowhereServerEndpoint,
    has_hopping_ips: bool,
    morph_enabled: bool,
    default_fingerprint: Option<BrowserFingerprint>,
    has_detour: bool,
}

fn parse_outbound_tls(
    object: &mut JsonObject,
    tls_ctx: &OutboundTlsContext<'_>,
    certificates: &mut Certificates<'_>,
    dns: &mut DnsReferences,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(RawTlsClientPlan, StreamPlan, Option<u64>), ConfigError> {
    let mut security =
        take_object(object, "security")?.ok_or_else(|| missing(object, "security"))?;
    let handshake_timeout_secs = take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
    let type_path = security.field_path("type");
    let sec_type = required_string(&mut security, "type")?;
    let mut settings = take_object(&mut security, "settings")?
        .unwrap_or_else(|| empty_object(security.field_path("settings")));
    security.finish()?;
    if sec_type != "tls" {
        return Err(invalid(
            type_path,
            "Nowhere outbound requires security.type \"tls\"",
        ));
    }

    reject_nowhere_ktls(&mut settings)?;
    let alpn_explicit = settings.get_exact("alpn").is_some();
    let alpn_path = settings.field_path("alpn");
    let alpn = parse_nowhere_alpn(&mut settings)?;
    let mut overrides = parse_client_hello_overrides(&mut settings)?;
    let (mut versions, min_explicit) = parse_nowhere_tls13_versions(&mut settings)?;
    validate_and_finalize_client_hello_overrides(
        &mut versions,
        min_explicit,
        &mut overrides,
        warnings,
    )?;
    let session_tickets = optional_bool(&mut settings, "sessionTickets")?.unwrap_or(true);
    let ech_obj = take_object(&mut settings, "ech")?;

    let is_quic = tls_ctx.carrier == NowhereCarrier::Quic;
    let fingerprint_path = settings.field_path("fingerprint");
    let (fingerprint, fingerprint_inherited) = parse_nowhere_fingerprint(
        &mut settings,
        is_quic,
        tls_ctx.default_fingerprint,
        &fingerprint_path,
    )?;

    let default_addr = (!tls_ctx.has_hopping_ips).then(|| tls_ctx.server.address.as_text());
    let insecure_path = settings.field_path("insecure");
    let ver = parse_client_verification_fields(
        &mut settings,
        certificates,
        &ClientVerificationOptions {
            directory_override: None,
            default_server_name: default_addr.as_deref(),
            fallback_verify_address: default_addr.as_deref(),
            allow_disable_sni: true,
            insecure_warning_message: None,
        },
        warnings,
    )?;
    if ver.insecure {
        return Err(invalid(
            insecure_path,
            "Nowhere outbound forbids security.settings.insecure: true; use trust.pinnedCertSha256Only for self-signed certificates",
        ));
    }
    if tls_ctx.has_hopping_ips
        && ver.server_name.is_none()
        && ver.verify_server_names.is_none()
        && !ver
            .trust
            .as_ref()
            .is_some_and(RemoteTlsTrustExpr::has_nameless_anchor)
    {
        return Err(invalid(
            settings.path(),
            "hopping.ips requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
        ));
    }
    let key_log_file = parse_key_log_file(&mut settings, certificates.directory(), warnings)?;
    let settings_path = settings.path().to_owned();
    settings.finish()?;

    if !tls_ctx.morph_enabled
        && alpn_explicit
        && matches!(
            fingerprint,
            Some(
                BrowserFingerprint::Chrome133
                    | BrowserFingerprint::Firefox148
                    | BrowserFingerprint::Safari26_3
            )
        )
    {
        warnings.push(ConfigWarning {
            path: alpn_path,
            message: "Nowhere ALPN [\"nw3\"] deviates from browser fingerprint ALPN characteristics when Morph is disabled".into(),
        });
    }

    let options = RawTlsOptions {
        versions: TlsVersions::Tls13,
        session_tickets,
    };
    let mut plan = TlsPlan::native_client(ver.server_name.unwrap_or_default(), alpn, fingerprint)
        .with_raw_options(options)
        .with_live_client_options(ver.trust_auto_reload, ver.client_cert)
        .with_client_verification(false, ver.disable_sni, ver.verify_server_names, ver.trust)
        .with_client_hello_overrides(
            overrides.disable_pq_key_exchange,
            overrides.key_exchange_groups.clone(),
            overrides.tls12_cipher_suites.clone(),
        )
        .with_client_key_log_file(key_log_file);
    if let Some(fp) = plan.fingerprint() {
        validate_and_warn_fingerprint_override(
            fp,
            options.versions,
            &overrides,
            &fingerprint_path,
            warnings,
        )?;
    }
    let ech = ech_obj
        .map(|obj| {
            parse_client_ech(
                obj,
                ClientEchContext {
                    directory: certificates.directory(),
                    effective_sni: plan.server_name(),
                    fingerprint: plan.fingerprint(),
                    dns: Some(dns),
                    flags: ClientEchFlags::empty()
                        .with(ClientEchFlags::QUIC_CARRIER, is_quic)
                        .with(ClientEchFlags::SUPPORTS_TLS13_MAX, true)
                        .with(ClientEchFlags::FINGERPRINT_INHERITED, fingerprint_inherited)
                        .with(ClientEchFlags::HAS_DETOUR, tls_ctx.has_detour)
                        .with(ClientEchFlags::DISABLE_SNI, ver.disable_sni),
                },
                warnings,
            )
        })
        .transpose()?
        .flatten();
    plan = plan.with_client_ech(ech);

    let raw_client = plan
        .raw_client()
        .cloned()
        .ok_or_else(|| invalid(settings_path, "compiled Nowhere client TLS plan missing"))?;
    let mut stream = StreamPlan::native(
        crate::stream::NativeTransport::Tcp(None),
        StreamSecurityPlan::Tls(plan),
    );
    if let Some(secs) = handshake_timeout_secs {
        stream = stream.with_handshake_timeout_secs(Some(secs));
    }
    Ok((raw_client, stream, handshake_timeout_secs))
}

fn parse_nowhere_fingerprint(
    settings: &mut JsonObject,
    is_quic: bool,
    default_fingerprint: Option<BrowserFingerprint>,
    fp_path: &str,
) -> Result<(Option<BrowserFingerprint>, bool), ConfigError> {
    match optional_string(settings, "fingerprint")? {
        None => {
            if is_quic {
                Ok((None, false))
            } else {
                Ok((default_fingerprint, default_fingerprint.is_some()))
            }
        }
        Some(raw) => {
            let parsed = parse_native_browser_fingerprint(&raw, fp_path.to_owned())?;
            if is_quic && parsed.is_some() {
                return Err(invalid(
                    fp_path,
                    "Nowhere QUIC outbound only supports fingerprint \"rustls\"",
                ));
            }
            Ok((parsed, false))
        }
    }
}
