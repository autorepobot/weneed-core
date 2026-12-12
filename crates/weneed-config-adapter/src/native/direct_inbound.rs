// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use serde_json::Value;
use weneed_routing_core::{Host, Network};

use super::rules::{host, port, string};
use super::{empty_object, invalid, optional_string, take_object, wrong_type};
use crate::json::{JsonObject, field_path};
use crate::{AddressPlan, ConfigError, ConfigWarning};

/// Normalized `host:port` target used by `direct` (`overrideTargets`, `portMap`) and `sniRouter` (`dest`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectTarget {
    pub host: AddressPlan,
    pub port: u16,
}

impl DirectTarget {
    /// Returns the Wire/Canonical representation (`[ipv6]:port`, `ipv4:port`, or `domain:port`).
    #[must_use]
    pub fn display_text(&self) -> String {
        match &self.host {
            AddressPlan::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            AddressPlan::Ip(IpAddr::V4(v4)) => format!("{v4}:{}", self.port),
            AddressPlan::Domain(domain) => format!("{domain}:{}", self.port),
        }
    }
}

/// Parses `"host:port"` or `"[ipv6]:port"` with canonical IPv4/IPv6/IDNA normalization.
pub(super) fn parse_host_port(raw: &str, path: &str) -> Result<DirectTarget, ConfigError> {
    let trimmed = raw.trim();
    if trimmed != raw || trimmed.is_empty() {
        return Err(invalid(path, "target must not be empty or padded with whitespace"));
    }
    let (address, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_part, port_part)) = rest.split_once("]:") else {
            return Err(invalid(path, "bracketed IPv6 target must follow [addr]:port"));
        };
        let v6 = ip_part
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid(path, "invalid IPv6 literal in bracketed target"))?;
        let ip = IpAddr::V6(v6).to_canonical();
        (AddressPlan::Ip(ip), port_part)
    } else {
        let Some((host_part, port_part)) = raw.rsplit_once(':') else {
            return Err(invalid(path, "expected host:port target"));
        };
        if host_part.contains(':') {
            return Err(invalid(path, "IPv6 targets must enclose the address in brackets ([::1]:port)"));
        }
        let parsed = match host(host_part, path)? {
            Host::Ip(ip) => AddressPlan::Ip(ip),
            Host::Domain(domain) => AddressPlan::Domain(domain.as_str().to_owned()),
        };
        (parsed, port_part)
    };
    let port_num = parse_canonical_decimal_port(port_str, path)?;
    Ok(DirectTarget {
        host: address,
        port: port_num,
    })
}

pub(super) fn parse_canonical_decimal_port(raw: &str, path: &str) -> Result<u16, ConfigError> {
    if raw.is_empty()
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid(
            path,
            "port must be a canonical non-zero decimal string in 1..=65535 without leading zeros",
        ));
    }
    let value: u16 = raw
        .parse()
        .map_err(|_| invalid(path, "port must be in 1..=65535"))?;
    if value == 0 {
        return Err(invalid(path, "port must be in 1..=65535"));
    }
    Ok(value)
}

/// Validated `protocol: "direct"` inbound plan (`L915-932`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectInboundPlan {
    override_address: Option<AddressPlan>,
    override_port: Option<u16>,
    override_targets: Vec<DirectTarget>,
    port_map: BTreeMap<u16, Vec<DirectTarget>>,
    udp_timeout_secs: Option<u64>,
    udp_timeout_path: Option<String>,
    owns_tcp: bool,
    owns_udp: bool,
}

impl DirectInboundPlan {
    #[must_use]
    pub const fn override_address(&self) -> Option<&AddressPlan> {
        self.override_address.as_ref()
    }

    #[must_use]
    pub const fn override_port(&self) -> Option<u16> {
        self.override_port
    }

    #[must_use]
    pub fn override_targets(&self) -> &[DirectTarget] {
        &self.override_targets
    }

    #[must_use]
    pub const fn port_map(&self) -> &BTreeMap<u16, Vec<DirectTarget>> {
        &self.port_map
    }

    #[must_use]
    pub const fn udp_timeout_secs(&self) -> Option<u64> {
        self.udp_timeout_secs
    }

    pub(super) fn udp_timeout_path(&self) -> Option<&str> {
        self.udp_timeout_path.as_deref()
    }

    #[must_use]
    pub const fn owns_tcp(&self) -> bool {
        self.owns_tcp
    }

    #[must_use]
    pub const fn owns_udp(&self) -> bool {
        self.owns_udp
    }
}

pub(super) fn parse(
    object: &mut JsonObject,
    has_listener: bool,
    has_port_listener: bool,
    networks: &[Network],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<DirectInboundPlan, ConfigError> {
    for forbidden in ["transport", "security", "multiplex"] {
        if object.get_exact(forbidden).is_some_and(|v| !v.is_null()) || object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "direct inbound does not accept transport, security, or multiplex",
            ));
        }
    }
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| empty_object(object.field_path("settings")));
    if settings.get_exact("users").is_some() {
        return Err(invalid(
            settings.field_path("users"),
            "direct inbound does not support users",
        ));
    }

    let addr_path = settings.field_path("overrideAddress");
    let override_address = optional_string(&mut settings, "overrideAddress")?
        .map(|raw| match host(&raw, &addr_path)? {
            Host::Ip(ip) => Ok(AddressPlan::Ip(ip)),
            Host::Domain(domain) => Ok(AddressPlan::Domain(domain.as_str().to_owned())),
        })
        .transpose()?;

    let port_path = settings.field_path("overridePort");
    let override_port = settings
        .take_exact("overridePort")
        .map(|val| port(&val, &port_path))
        .transpose()?;

    let targets_path = settings.field_path("overrideTargets");
    let override_targets = if let Some(raw_targets) = settings.take_exact("overrideTargets") {
        parse_target_list(raw_targets, &targets_path)?
    } else {
        Vec::new()
    };

    let map_path = settings.field_path("portMap");
    let port_map_raw = settings.take_exact("portMap");
    let mut port_map = BTreeMap::new();
    let has_port_map = port_map_raw.is_some();
    if let Some(raw_map) = port_map_raw {
        if !has_port_listener {
            return Err(invalid(
                &map_path,
                "portMap is forbidden on listenerless or unixPath-only direct inbounds",
            ));
        }
        let Value::Object(entries) = raw_map else {
            return Err(wrong_type(&map_path, "object"));
        };
        for (key, value) in entries {
            let entry_path = field_path(&map_path, &key);
            let port_num = parse_canonical_decimal_port(&key, &entry_path)?;
            let targets = match value {
                Value::String(s) => vec![parse_host_port(&s, &entry_path)?],
                val @ Value::Array(_) => parse_target_list(val, &entry_path)?,
                _ => {
                    return Err(invalid(
                        &entry_path,
                        "portMap value must be a host:port string or non-empty array",
                    ));
                }
            };
            port_map.insert(port_num, targets);
        }
    }

    let has_single_override = override_address.is_some() || override_port.is_some();
    if !override_targets.is_empty() && (has_single_override || has_port_map) {
        return Err(invalid(
            &targets_path,
            "overrideTargets is mutually exclusive with overrideAddress, overridePort, and portMap",
        ));
    }
    if has_port_map && has_single_override {
        return Err(invalid(
            &map_path,
            "portMap is mutually exclusive with overrideAddress and overridePort",
        ));
    }

    let udp_timeout_path = settings.field_path("udpTimeoutSecs");
    let (udp_timeout_secs, udp_timeout_path_opt) =
        if let Some(val) = settings.take_exact("udpTimeoutSecs") {
            let secs = super::integer(&udp_timeout_path, &val)?;
            (Some(secs), Some(udp_timeout_path))
        } else {
            (None, None)
        };
    settings.finish()?;

    let owns_tcp = has_listener && networks.contains(&Network::Tcp);
    let owns_udp = has_listener && networks.contains(&Network::Udp);
    let _ = &warnings;
    Ok(DirectInboundPlan {
        override_address,
        override_port,
        override_targets,
        port_map,
        udp_timeout_secs,
        udp_timeout_path: udp_timeout_path_opt,
        owns_tcp,
        owns_udp,
    })
}

pub(super) fn warn_unused_udp_timeouts(
    inbounds: &[crate::InboundHandlerPlan],
    warnings: &mut Vec<ConfigWarning>,
) {
    // Check if any direct inbound has udpTimeoutSecs configured without either its own UDP
    // listener or any upstream inbound detour injecting UDP traffic into it.
    let udp_detour_targets: HashSet<usize> = inbounds
        .iter()
        .filter_map(crate::InboundHandlerPlan::detour)
        .filter(|d| d.supports_udp)
        .map(|d| d.inbound_index)
        .collect();
    for (idx, inbound) in inbounds.iter().enumerate() {
        if let crate::InboundProtocolPlan::Direct(direct) = inbound.protocol()
            && direct.udp_timeout_secs.is_some()
            && !direct.owns_udp()
            && !udp_detour_targets.contains(&idx)
            && let Some(path) = direct.udp_timeout_path()
        {
            warnings.push(ConfigWarning {
                path: path.to_owned(),
                message: "direct inbound has no UDP listener; udpTimeoutSecs is inactive".into(),
            });
        }
    }
}

fn parse_target_list(value: Value, path: &str) -> Result<Vec<DirectTarget>, ConfigError> {
    let Value::Array(items) = value else {
        return Err(wrong_type(path, "array of host:port strings"));
    };
    if items.is_empty() {
        return Err(invalid(path, "target list must be non-empty"));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        let text = string(item, &item_path)?;
        let target = parse_host_port(&text, &item_path)?;
        if !seen.insert(target.display_text()) {
            return Err(invalid(item_path, "duplicate target entry"));
        }
        out.push(target);
    }
    Ok(out)
}
