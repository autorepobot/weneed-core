// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use weneed_routing_core::{DnsResolverId, DomainName};

use super::{
    invalid, integer, optional_bool, optional_string, take_object,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, OutboundHandlerPlan, StreamSecurityPlan};

pub const DEFAULT_NTP_SERVER: &str = "time.apple.com";
pub const DEFAULT_NTP_PORT: u16 = 123;
pub const DEFAULT_NTP_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_NTP_INTERVAL_SECS: u64 = 1800;

/// Validated `general.ntp` client plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNtpPlan {
    pub enabled: bool,
    pub server: Box<str>,
    pub port: u16,
    pub timeout_secs: u64,
    pub interval_secs: u64,
    pub write_to_system: bool,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub domain_resolver: Option<DnsResolverId>,
}

impl Default for NativeNtpPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            server: DEFAULT_NTP_SERVER.into(),
            port: DEFAULT_NTP_PORT,
            timeout_secs: DEFAULT_NTP_TIMEOUT_SECS,
            interval_secs: DEFAULT_NTP_INTERVAL_SECS,
            write_to_system: false,
            detour: None,
            detour_index: None,
            domain_resolver: None,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct PendingNtp {
    pub(super) plan: NativeNtpPlan,
    server_path: Option<String>,
    detour: Option<(String, String)>,
    domain_resolver: Option<(String, String)>,
}

impl PendingNtp {
    pub(super) fn finish(
        self,
        outbounds: &[OutboundHandlerPlan],
        dns_references: &mut super::dns::DnsReferences,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<NativeNtpPlan, ConfigError> {
        let mut plan = self.plan;
        if !plan.enabled {
            return Ok(plan);
        }
        if let Some((tag, path)) = self.domain_resolver {
            let id = dns_references.link(&tag, &path)?;
            plan.domain_resolver = Some(id);
        }
        if let Some((tag, path)) = self.detour {
            let Some(idx) = outbounds.iter().position(|o| o.tag() == tag) else {
                return Err(invalid(&path, "NTP detour outbound tag does not exist"));
            };
            if !super::group::outbound_supports_udp(idx, outbounds) {
                return Err(invalid(
                    &path,
                    "NTP detour outbound does not support UDP relay",
                ));
            }
            // Warn when an NTP detour relies on TLS/REALITY (including QUIC TLS protocols
            // such as Hysteria 2 and TUIC) before clock synchronization.
            let reachable = super::group::collect_reachable_outbounds(idx, outbounds);
            let uses_tls_or_reality = reachable.iter().any(|&member_idx| {
                outbounds.get(member_idx).is_some_and(|outbound| {
                    matches!(
                        outbound.protocol(),
                        crate::OutboundProtocolPlan::Hysteria2(_)
                            | crate::OutboundProtocolPlan::Tuic(_)
                            | crate::OutboundProtocolPlan::Nowhere(_)
                    ) || outbound.stream().is_some_and(|stream| {
                        matches!(
                            stream.security(),
                            StreamSecurityPlan::Tls(_) | StreamSecurityPlan::Reality(_)
                        )
                    })
                })
            });
            if uses_tls_or_reality {
                warnings.push(ConfigWarning {
                    path,
                    message: "high severity: NTP detour routes through a TLS/REALITY outbound that depends on an accurate system clock".into(),
                });
            }
            plan.detour = Some(tag.into_boxed_str());
            plan.detour_index = Some(idx);
        } else if let Some(path) = self.server_path {
            // Retain path validation hook if future DNS resolvers expose detour references.
            let _ = path;
        }
        Ok(plan)
    }
}

pub(super) fn parse(
    general: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<PendingNtp, ConfigError> {
    let Some(mut obj) = take_object(general, "ntp")? else {
        return Ok(PendingNtp::default());
    };
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);

    let mut plan = NativeNtpPlan {
        enabled,
        ..NativeNtpPlan::default()
    };

    let mut has_siblings = false;
    let mut server_path_out = None;
    let server_path = obj.field_path("server");
    if let Some(raw_server) = optional_string(&mut obj, "server")? {
        has_siblings = true;
        validate_ntp_server(&raw_server, enabled, &server_path)?;
        plan.server = raw_server.into_boxed_str();
        server_path_out = Some(server_path);
    }

    let port_path = obj.field_path("port");
    if let Some(val) = obj.take_exact("port") {
        has_siblings = true;
        let raw = integer(&port_path, &val)?;
        let port = u16::try_from(raw)
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| invalid(&port_path, "NTP port must be in 1..=65535"))?;
        plan.port = port;
    }

    let interval_path = obj.field_path("intervalSecs");
    if let Some(val) = obj.take_exact("intervalSecs") {
        has_siblings = true;
        let raw = integer(&interval_path, &val)?;
        if raw < 60 {
            return Err(invalid(
                &interval_path,
                "NTP intervalSecs must be at least 60 seconds",
            ));
        }
        plan.interval_secs = raw;
    }

    let timeout_path = obj.field_path("timeoutSecs");
    if let Some(val) = obj.take_exact("timeoutSecs") {
        has_siblings = true;
        let raw = integer(&timeout_path, &val)?;
        if raw == 0 {
            return Err(invalid(
                &timeout_path,
                "NTP timeoutSecs must be greater than 0",
            ));
        }
        plan.timeout_secs = raw;
    }

    if plan.timeout_secs >= plan.interval_secs {
        return Err(invalid(
            if timeout_path.is_empty() {
                obj.path().to_owned()
            } else {
                timeout_path
            },
            "NTP timeoutSecs must be strictly less than intervalSecs",
        ));
    }

    if let Some(write_to_system) = optional_bool(&mut obj, "writeToSystem")? {
        has_siblings = true;
        plan.write_to_system = write_to_system;
    }

    let detour_path = obj.field_path("detour");
    let detour = optional_string(&mut obj, "detour")?.map(|tag| {
        has_siblings = true;
        if tag.is_empty() {
            return Err(invalid(&detour_path, "NTP detour tag cannot be empty"));
        }
        Ok((tag, detour_path))
    }).transpose()?;

    let resolver_path = obj.field_path("domainResolver");
    let domain_resolver = optional_string(&mut obj, "domainResolver")?.map(|tag| {
        has_siblings = true;
        if tag.is_empty() {
            return Err(invalid(
                &resolver_path,
                "NTP domainResolver tag cannot be empty",
            ));
        }
        Ok((tag, resolver_path))
    }).transpose()?;

    obj.finish()?;

    if !enabled && has_siblings {
        warnings.push(ConfigWarning {
            path: enabled_path,
            message: "general.ntp is disabled; sibling NTP fields are ignored".into(),
        });
    }

    Ok(PendingNtp {
        plan,
        server_path: server_path_out,
        detour,
        domain_resolver,
    })
}

fn validate_ntp_server(raw: &str, enabled: bool, path: &str) -> Result<(), ConfigError> {
    if raw.is_empty() {
        if enabled {
            return Err(invalid(path, "NTP server cannot be empty"));
        }
        return Ok(());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        if canonical.is_unspecified()
            || canonical.is_multicast()
            || matches!(canonical, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(invalid(
                path,
                "NTP server IP cannot be unspecified, multicast, or broadcast",
            ));
        }
        return Ok(());
    }
    DomainName::new(raw.to_owned())
        .map(|_| ())
        .map_err(|_| invalid(path, "NTP server must be a valid domain or IP address"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::parse_native_config_json;

    #[test]
    fn ntp_warns_for_hysteria2_and_tuic_detours_and_ignores_stale_refs_when_disabled() {
        let base_in = json!([{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18921},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]);

        // 1. Disabled NTP with stale detour and domainResolver must warn & ignore (NOT hard-error).
        let disabled_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "ntp": {
                    "enabled": false,
                    "detour": "deleted-outbound",
                    "domainResolver": "deleted-resolver"
                }
            },
            "inbound": base_in,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let disabled_plan = parse_native_config_json(&disabled_cfg.to_string()).unwrap();
        assert!(!disabled_plan.ntp().enabled);
        assert!(disabled_plan.ntp().detour.is_none());
        assert!(disabled_plan.ntp().domain_resolver.is_none());
        assert!(
            disabled_plan
                .warnings()
                .iter()
                .any(|w| w.message.contains("general.ntp is disabled")),
            "expected disabled NTP sibling warning, got {:?}",
            disabled_plan.warnings()
        );

        // 2. NTP detoured through Hysteria 2 must trigger a high-severity TLS/REALITY warning.
        let hy2_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "ntp": {"enabled": true, "detour": "hy2"}
            },
            "inbound": base_in,
            "outbound": [
                {"tag": "direct", "protocol": "direct"},
                {
                    "tag": "hy2",
                    "protocol": "hysteria2",
                    "server": {"address": "203.0.113.10", "port": 443},
                    "settings": {"password": "secret"},
                    "security": {"type": "tls", "settings": {"serverName": "hy2.example"}}
                }
            ],
            "route": {"final": "direct"}
        });
        let hy2_plan = parse_native_config_json(&hy2_cfg.to_string()).unwrap();
        assert!(
            hy2_plan
                .warnings()
                .iter()
                .any(|w| w.message.contains("high severity: NTP detour routes through a TLS/REALITY outbound")),
            "expected bootstrap detour warning for Hysteria 2 detour, got {:?}",
            hy2_plan.warnings()
        );

        // 3. NTP detoured through TUIC must trigger the same warning, including via a selector.
        let tuic_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "ntp": {"enabled": true, "detour": "grp"}
            },
            "inbound": base_in,
            "outbound": [
                {"tag": "direct", "protocol": "direct"},
                {
                    "tag": "tuic",
                    "protocol": "tuic",
                    "server": {"address": "203.0.113.11", "port": 443},
                    "settings": {
                        "uuid": "6dec0654-6382-4dfd-a88c-99a21af56925",
                        "password": "secret"
                    },
                    "security": {"type": "tls", "settings": {"serverName": "tuic.example"}}
                },
                {
                    "tag": "grp",
                    "group": "selector",
                    "settings": {"members": ["tuic"]}
                }
            ],
            "route": {"final": "direct"}
        });
        let tuic_plan = parse_native_config_json(&tuic_cfg.to_string()).unwrap();
        assert!(
            tuic_plan
                .warnings()
                .iter()
                .any(|w| w.message.contains("high severity: NTP detour routes through a TLS/REALITY outbound")),
            "expected bootstrap detour warning for TUIC group detour, got {:?}",
            tuic_plan.warnings()
        );
    }
}
