// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native `protocol: "redirect"` and `protocol: "tproxy"` inbound plans (`P:L965-979`).

use super::tun::{self, NativeTunUdpNatPlan};
use super::integer;
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

/// Validated `protocol: "redirect"` inbound plan (`P:L965-969`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RedirectInboundPlan {}

/// Validated `protocol: "tproxy"` inbound plan (`P:L970-979`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TproxyInboundPlan {
    owns_tcp: bool,
    owns_udp: bool,
    udp_timeout_secs: Option<u64>,
    udp_timeout_path: Option<Box<str>>,
    udp_nat: NativeTunUdpNatPlan,
}

impl TproxyInboundPlan {
    #[must_use]
    pub const fn owns_tcp(&self) -> bool {
        self.owns_tcp
    }

    #[must_use]
    pub const fn owns_udp(&self) -> bool {
        self.owns_udp
    }

    /// Explicitly configured `settings.udpTimeoutSecs` (`Some(0)` disables timeout).
    #[must_use]
    pub const fn udp_timeout_secs(&self) -> Option<u64> {
        self.udp_timeout_secs
    }

    #[must_use]
    pub fn udp_timeout_path(&self) -> Option<&str> {
        self.udp_timeout_path.as_deref()
    }

    #[must_use]
    pub const fn udp_nat(&self) -> NativeTunUdpNatPlan {
        self.udp_nat
    }
}

pub(super) fn parse_redirect_settings(
    settings: Option<JsonObject>,
) -> Result<RedirectInboundPlan, ConfigError> {
    if let Some(settings) = settings {
        settings.finish()?;
    }
    Ok(RedirectInboundPlan {})
}

pub(super) fn parse_tproxy_settings(
    settings: Option<JsonObject>,
    owns_tcp: bool,
    owns_udp: bool,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<TproxyInboundPlan, ConfigError> {
    let mut udp_timeout_secs = None;
    let mut udp_timeout_path = None;
    let mut udp_nat = if owns_udp {
        default_udp_nat.unwrap_or_default()
    } else {
        NativeTunUdpNatPlan::default()
    };
    if let Some(mut settings) = settings {
        if let Some(val) = settings.take_exact("udpTimeoutSecs") {
            let path = settings.field_path("udpTimeoutSecs");
            let secs = integer(&path, &val)?;
            udp_timeout_secs = Some(secs);
            udp_timeout_path = Some(path.into_boxed_str());
        }
        udp_nat = tun::parse_inbound_udp_nat(
            &mut settings,
            owns_udp,
            "tproxy inbound has no UDP listener; udpNat is inactive",
            default_udp_nat,
            warnings,
        )?;
        settings.finish()?;
    }
    if !owns_udp && let Some(path) = udp_timeout_path.as_deref() {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "tproxy inbound has no UDP listener; udpTimeoutSecs is inactive".into(),
        });
    }
    Ok(TproxyInboundPlan {
        owns_tcp,
        owns_udp,
        udp_timeout_secs,
        udp_timeout_path,
        udp_nat,
    })
}
