// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native Nowhere Protocol (NW3) reverse Egress configuration plans and parsers
//! (`inbound[].protocol = "nowhereEgress"` and `outbound[].protocol = "nowhereEgress"`).

pub(in crate::native) mod identity;
mod validate;

#[cfg(test)]
mod tests;

pub(in crate::native) use validate::{NowhereEgressValidationContext, finalize_and_validate};

use crate::json::JsonObject;
use crate::{ConfigError, NativeTunUdpNatPlan};

use super::{integer, invalid, missing, optional_bool, optional_string, required_string, take_object};

/// Default `outbound[].settings.maxPendingTls` on Portal `nowhereEgress` outbounds.
pub const DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS: u32 = 128;
/// Minimum `outbound[].settings.maxPendingTls` (`1`).
pub const MIN_NOWHERE_EGRESS_MAX_PENDING_TLS: u32 = 1;
/// Maximum `outbound[].settings.maxPendingTls` (`1023`).
pub const MAX_NOWHERE_EGRESS_MAX_PENDING_TLS: u32 = 1023;

/// Default `inbound[].settings.tlsPoolMax` on Egress `nowhereEgress` inbounds.
pub const DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX: u32 = 128;
/// Minimum `inbound[].settings.tlsPoolMax` (`1`).
pub const MIN_NOWHERE_EGRESS_TLS_POOL_MAX: u32 = 1;
/// Maximum `inbound[].settings.tlsPoolMax` (`1024`).
pub const MAX_NOWHERE_EGRESS_TLS_POOL_MAX: u32 = 1024;

/// Default `settings.tlsStandbyTtlSecs` (`120` seconds).
pub const DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS: u64 = 120;
/// Minimum `settings.tlsStandbyTtlSecs` (`5` seconds).
pub const MIN_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS: u64 = 5;
/// Maximum `settings.tlsStandbyTtlSecs` (`3600` seconds).
pub const MAX_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS: u64 = 3600;

/// Default `inbound[].settings.reconnectIntervalSecs` (`3` seconds).
pub const DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS: u64 = 3;
/// Minimum `inbound[].settings.reconnectIntervalSecs` (`1` second).
pub const MIN_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS: u64 = 1;
/// Maximum `inbound[].settings.reconnectIntervalSecs` (`300` seconds).
pub const MAX_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS: u64 = 300;

/// Validated `inbound[].protocol = "nowhereEgress"` (remote Egress responder) plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNowhereEgressInboundPlan {
    peer: identity::Identity,
    outbound_tag: Box<str>,
    outbound_index: usize,
    detour_tag: Option<Box<str>>,
    detour_inbound_index: Option<usize>,
    tls_pool_max: u32,
    tls_standby_ttl_secs: u64,
    reconnect_interval_secs: u64,
    udp_nat: NativeTunUdpNatPlan,
    outbound_path: String,
    detour_path: Option<String>,
    explicit_tls_pool_max_path: Option<String>,
    explicit_tls_standby_ttl_path: Option<String>,
}

impl NativeNowhereEgressInboundPlan {
    /// Private hot-reload pool identity scoped to the bound `nowhere` outbound and security inputs.
    #[must_use]
    pub const fn handoff_identity(&self) -> &[u8; 32] {
        &self.peer.0
    }

    /// Tag of the bound same-instance `protocol: "nowhere"` outbound.
    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    /// Resolved index of the bound `protocol: "nowhere"` outbound in `CoreConfigPlan::outbounds()`.
    #[must_use]
    pub const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    /// Optional inbound detour target tag.
    #[must_use]
    pub fn detour_tag(&self) -> Option<&str> {
        self.detour_tag.as_deref()
    }

    /// Resolved index of the optional inbound detour target in `CoreConfigPlan::inbounds()`.
    #[must_use]
    pub const fn detour_inbound_index(&self) -> Option<usize> {
        self.detour_inbound_index
    }

    /// Maximum TLS Hydra standby pool size (`1..=1024`, default `128`; TLS carrier only).
    #[must_use]
    pub const fn tls_pool_max(&self) -> u32 {
        self.tls_pool_max
    }

    /// TLS standby connection TTL in seconds (`5..=3600`, default `120`; TLS carrier only).
    #[must_use]
    pub const fn tls_standby_ttl_secs(&self) -> u64 {
        self.tls_standby_ttl_secs
    }

    /// Cooldown interval in seconds after QUIC disconnect or TLS seed failure (`1..=300`, default `3`).
    #[must_use]
    pub const fn reconnect_interval_secs(&self) -> u64 {
        self.reconnect_interval_secs
    }

    /// Effective UDP NAT policy inherited from `general.defaults.inbound.udpNat` when the bound
    /// `nowhere` outbound enables `udpRelay` (or [`NativeTunUdpNatPlan::default`] otherwise).
    #[must_use]
    pub const fn udp_nat(&self) -> NativeTunUdpNatPlan {
        self.udp_nat
    }
}

/// Validated `outbound[].protocol = "nowhereEgress"` (Portal reverse egress pool) plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNowhereEgressOutboundPlan {
    peer: identity::Identity,
    inbound_tag: Box<str>,
    inbound_index: usize,
    tcp_relay: bool,
    udp_relay: bool,
    max_pending_tls: u32,
    tls_standby_ttl_secs: u64,
    inbound_path: String,
    explicit_max_pending_tls_path: Option<String>,
    explicit_tls_standby_ttl_path: Option<String>,
}

impl NativeNowhereEgressOutboundPlan {
    /// Private hot-reload pool identity scoped to the bound `nowhere` inbound and security inputs.
    #[must_use]
    pub const fn handoff_identity(&self) -> &[u8; 32] {
        &self.peer.0
    }

    /// Tag of the bound same-instance `protocol: "nowhere"` Portal inbound.
    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    /// Resolved index of the bound `protocol: "nowhere"` inbound in `CoreConfigPlan::inbounds()`.
    #[must_use]
    pub const fn inbound_index(&self) -> usize {
        self.inbound_index
    }

    /// Whether TCP stream relay is enabled on this Portal `nowhereEgress` outbound.
    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    /// Whether UDP datagram relay is enabled on this Portal `nowhereEgress` outbound.
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    /// Maximum queued flows awaiting TLS standby connection claim (`1..=1023`, default `128`).
    #[must_use]
    pub const fn max_pending_tls(&self) -> u32 {
        self.max_pending_tls
    }

    /// TLS standby connection TTL in seconds (`5..=3600`, default `120`).
    #[must_use]
    pub const fn tls_standby_ttl_secs(&self) -> u64 {
        self.tls_standby_ttl_secs
    }
}

fn parse_optional_u32_range(
    object: &mut JsonObject,
    field: &str,
    min: u32,
    max: u32,
    reason: &'static str,
) -> Result<Option<(u32, String)>, ConfigError> {
    let Some(val) = object.take_exact(field) else {
        return Ok(None);
    };
    let path = object.field_path(field);
    let raw = integer(&path, &val)?;
    let parsed = u32::try_from(raw).map_err(|_| invalid(&path, reason))?;
    if !(min..=max).contains(&parsed) {
        return Err(invalid(&path, reason));
    }
    Ok(Some((parsed, path)))
}

fn parse_optional_u64_range(
    object: &mut JsonObject,
    field: &str,
    min: u64,
    max: u64,
    reason: &'static str,
) -> Result<Option<(u64, String)>, ConfigError> {
    let Some(val) = object.take_exact(field) else {
        return Ok(None);
    };
    let path = object.field_path(field);
    let parsed = integer(&path, &val)?;
    if !(min..=max).contains(&parsed) {
        return Err(invalid(&path, reason));
    }
    Ok(Some((parsed, path)))
}

pub(in crate::native) fn parse_inbound(
    object: &mut JsonObject,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
) -> Result<NativeNowhereEgressInboundPlan, ConfigError> {
    for forbidden in ["listen", "transport", "security", "multiplex"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "nowhereEgress inbound does not support listen, transport, security, or multiplex",
            ));
        }
    }
    let detour_path = object.field_path("detour");
    let detour_tag = match optional_string(object, "detour")? {
        Some(tag) if tag.is_empty() => {
            return Err(invalid(&detour_path, "nowhereEgress detour must be non-empty"));
        }
        other => other,
    };

    let mut settings =
        take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let outbound_path = settings.field_path("outbound");
    let outbound = required_string(&mut settings, "outbound")?;

    let (tls_pool_max, explicit_tls_pool_max_path) = match parse_optional_u32_range(
        &mut settings,
        "tlsPoolMax",
        MIN_NOWHERE_EGRESS_TLS_POOL_MAX,
        MAX_NOWHERE_EGRESS_TLS_POOL_MAX,
        "tlsPoolMax must be in 1..=1024",
    )? {
        Some((v, path)) => (v, Some(path)),
        None => (DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX, None),
    };

    let (tls_standby_ttl_secs, explicit_tls_standby_ttl_path) = match parse_optional_u64_range(
        &mut settings,
        "tlsStandbyTtlSecs",
        MIN_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
        MAX_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
        "tlsStandbyTtlSecs must be in 5..=3600",
    )? {
        Some((v, path)) => (v, Some(path)),
        None => (DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS, None),
    };

    let reconnect_interval_secs = parse_optional_u64_range(
        &mut settings,
        "reconnectIntervalSecs",
        MIN_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
        MAX_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
        "reconnectIntervalSecs must be in 1..=300",
    )?
    .map_or(DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS, |(v, _)| v);

    settings.finish()?;
    Ok(NativeNowhereEgressInboundPlan {
        peer: identity::Identity::default(),
        outbound_tag: outbound.into_boxed_str(),
        outbound_index: 0,
        detour_path: detour_tag.is_some().then_some(detour_path),
        detour_tag: detour_tag.map(String::into_boxed_str),
        detour_inbound_index: None,
        tls_pool_max,
        tls_standby_ttl_secs,
        reconnect_interval_secs,
        udp_nat: default_udp_nat.unwrap_or_default(),
        outbound_path,
        explicit_tls_pool_max_path,
        explicit_tls_standby_ttl_path,
    })
}

pub(in crate::native) fn parse_outbound(
    object: &mut JsonObject,
) -> Result<NativeNowhereEgressOutboundPlan, ConfigError> {
    for forbidden in ["server", "dial", "transport", "security", "multiplex"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "nowhereEgress outbound does not support server, dial, transport, security, or multiplex",
            ));
        }
    }

    let mut settings =
        take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let inbound_path = settings.field_path("inbound");
    let inbound = required_string(&mut settings, "inbound")?;

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "nowhereEgress outbound cannot disable both tcpRelay and udpRelay",
        ));
    }

    let (max_pending_tls, explicit_max_pending_tls_path) = match parse_optional_u32_range(
        &mut settings,
        "maxPendingTls",
        MIN_NOWHERE_EGRESS_MAX_PENDING_TLS,
        MAX_NOWHERE_EGRESS_MAX_PENDING_TLS,
        "maxPendingTls must be in 1..=1023",
    )? {
        Some((v, path)) => (v, Some(path)),
        None => (DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS, None),
    };

    let (tls_standby_ttl_secs, explicit_tls_standby_ttl_path) = match parse_optional_u64_range(
        &mut settings,
        "tlsStandbyTtlSecs",
        MIN_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
        MAX_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
        "tlsStandbyTtlSecs must be in 5..=3600",
    )? {
        Some((v, path)) => (v, Some(path)),
        None => (DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS, None),
    };

    settings.finish()?;
    Ok(NativeNowhereEgressOutboundPlan {
        peer: identity::Identity::default(),
        inbound_tag: inbound.into_boxed_str(),
        inbound_index: 0,
        tcp_relay,
        udp_relay,
        max_pending_tls,
        tls_standby_ttl_secs,
        inbound_path,
        explicit_max_pending_tls_path,
        explicit_tls_standby_ttl_path,
    })
}
