// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde_json::Value;

use super::{
    invalid, missing, optional_bool, optional_string, required_string, take_array, take_object,
    wrong_type,
};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, InboundHandlerPlan, InboundListenPlan, InboundProtocolPlan,
    SocksAuthPlan, StreamNetwork, StreamPlan, StreamSecurityPlan,
};

/// Global QUIC UDP transport switches (`general.quic`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeQuicGeneralPlan {
    pub gso: bool,
    pub ecn: bool,
}

impl Default for NativeQuicGeneralPlan {
    fn default() -> Self {
        Self {
            gso: true,
            ecn: true,
        }
    }
}

pub(super) fn parse_quic(mut obj: JsonObject) -> Result<NativeQuicGeneralPlan, ConfigError> {
    let gso = optional_bool(&mut obj, "gso")?.unwrap_or(true);
    let ecn = optional_bool(&mut obj, "ecn")?.unwrap_or(true);
    obj.finish()?;
    Ok(NativeQuicGeneralPlan { gso, ecn })
}

/// Validates `general.networkNamespaces` (`L334-348`) for an explicit host OS flag.
///
/// # Errors
/// Returns a [`ConfigError`] if non-empty entries are configured on a non-Linux host,
/// or if any namespace tag, type, path, or `pidFile` is malformed or duplicated.
pub fn parse_network_namespaces_for_os(
    value: Value,
    path: &str,
    is_linux: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Vec<String>, ConfigError> {
    let Value::Array(items) = value else {
        return Err(wrong_type(path, "array"));
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if !is_linux {
        return Err(invalid(
            path,
            "general.networkNamespaces is supported only on Linux",
        ));
    }
    let mut tags = Vec::with_capacity(items.len());
    let mut seen_tags = HashSet::with_capacity(items.len());
    let mut seen_pids = HashSet::new();
    for (index, item) in items.into_iter().enumerate() {
        let item_path = format!("{path}[{index}]");
        let mut obj = JsonObject::from_value(item, item_path)?;
        let tag_path = obj.field_path("tag");
        let tag = required_string(&mut obj, "tag")?;
        if tag.is_empty() || tag.contains('/') || tag.contains('\0') {
            return Err(invalid(
                &tag_path,
                "networkNamespaces tag must be non-empty and cannot contain '/' or NUL",
            ));
        }
        if !seen_tags.insert(tag.clone()) {
            return Err(invalid(&tag_path, "duplicate networkNamespaces tag"));
        }
        let type_path = obj.field_path("type");
        let kind = required_string(&mut obj, "type")?;
        match kind.as_str() {
            "existing" => {
                let mut settings =
                    take_object(&mut obj, "settings")?.ok_or_else(|| missing(&obj, "settings"))?;
                let ns_path_field = settings.field_path("path");
                let ns_path = required_string(&mut settings, "path")?;
                if ns_path.is_empty() || ns_path.contains('\0') {
                    return Err(invalid(
                        ns_path_field,
                        "networkNamespaces existing path must be non-empty",
                    ));
                }
                settings.finish()?;
            }
            "unshare" => {
                if let Some(mut settings) = take_object(&mut obj, "settings")? {
                    if let Some(pid_file) = optional_string(&mut settings, "pidFile")? {
                        let pid_path = settings.field_path("pidFile");
                        if pid_file.trim().is_empty() || pid_file.contains('\0') {
                            return Err(invalid(
                                &pid_path,
                                "networkNamespaces pidFile must be non-empty",
                            ));
                        }
                        if !seen_pids.insert(pid_file) {
                            return Err(invalid(
                                &pid_path,
                                "duplicate pidFile across unshare networkNamespaces entries",
                            ));
                        }
                    }
                    settings.finish()?;
                }
            }
            _ => {
                return Err(invalid(
                    type_path,
                    "supported networkNamespaces types are existing and unshare",
                ));
            }
        }
        obj.finish()?;
        warnings.push(ConfigWarning {
            path: tag_path,
            message: format!("networkNamespaces entry {tag:?} is not referenced by any socket").into(),
        });
        tags.push(tag);
    }
    Ok(tags)
}

/// Kind of declared `general.networkNamespaces[]` entry (`P:L334-348`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeNetworkNamespaceKind {
    Existing { path: Box<str> },
    Unshare { pid_file: Option<Box<str>> },
}

/// Validated `general.networkNamespaces[]` entry (`P:L334-348`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNetworkNamespacePlan {
    pub tag: Box<str>,
    pub kind: NativeNetworkNamespaceKind,
}

/// Resolves an explicit `path` or short netns name (`wan2` -> `/run/netns/wan2`).
#[must_use]
pub fn resolve_linux_netns_path(path_or_name: &str) -> String {
    if path_or_name.starts_with('/') {
        path_or_name.to_owned()
    } else {
        format!("/run/netns/{path_or_name}")
    }
}

/// Validates and compiles `general.networkNamespaces` without premature unused-tag warnings.
pub(super) fn parse_network_namespaces(
    value: Value,
    path: &str,
    is_linux: bool,
) -> Result<(Vec<NativeNetworkNamespacePlan>, Vec<String>), ConfigError> {
    let Value::Array(items) = value else {
        return Err(wrong_type(path, "array"));
    };
    if items.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    if !is_linux {
        return Err(invalid(
            path,
            "general.networkNamespaces is supported only on Linux",
        ));
    }
    let mut plans = Vec::with_capacity(items.len());
    let mut tag_paths = Vec::with_capacity(items.len());
    let mut seen_tags = HashSet::with_capacity(items.len());
    let mut seen_pids = HashSet::new();
    for (index, item) in items.into_iter().enumerate() {
        let item_path = format!("{path}[{index}]");
        let mut obj = JsonObject::from_value(item, item_path)?;
        let tag_path = obj.field_path("tag");
        let tag = required_string(&mut obj, "tag")?;
        if tag.is_empty() || tag.contains('/') || tag.contains('\0') {
            return Err(invalid(
                &tag_path,
                "networkNamespaces tag must be non-empty and cannot contain '/' or NUL",
            ));
        }
        if !seen_tags.insert(tag.clone()) {
            return Err(invalid(&tag_path, "duplicate networkNamespaces tag"));
        }
        let type_path = obj.field_path("type");
        let kind_str = required_string(&mut obj, "type")?;
        let kind = match kind_str.as_str() {
            "existing" => {
                let mut settings =
                    take_object(&mut obj, "settings")?.ok_or_else(|| missing(&obj, "settings"))?;
                let ns_path_field = settings.field_path("path");
                let ns_path = required_string(&mut settings, "path")?;
                if ns_path.is_empty() || ns_path.contains('\0') {
                    return Err(invalid(
                        ns_path_field,
                        "networkNamespaces existing path must be non-empty",
                    ));
                }
                settings.finish()?;
                NativeNetworkNamespaceKind::Existing {
                    path: resolve_linux_netns_path(&ns_path).into_boxed_str(),
                }
            }
            "unshare" => {
                let pid_file = if let Some(mut settings) = take_object(&mut obj, "settings")? {
                    let pid = if let Some(pid_file) = optional_string(&mut settings, "pidFile")? {
                        let pid_path = settings.field_path("pidFile");
                        if pid_file.trim().is_empty() || pid_file.contains('\0') {
                            return Err(invalid(
                                &pid_path,
                                "networkNamespaces pidFile must be non-empty",
                            ));
                        }
                        if !seen_pids.insert(pid_file.clone()) {
                            return Err(invalid(
                                &pid_path,
                                "duplicate pidFile across unshare networkNamespaces entries",
                            ));
                        }
                        Some(pid_file.into_boxed_str())
                    } else {
                        None
                    };
                    settings.finish()?;
                    pid
                } else {
                    None
                };
                NativeNetworkNamespaceKind::Unshare { pid_file }
            }
            _ => {
                return Err(invalid(
                    type_path,
                    "supported networkNamespaces types are existing and unshare",
                ));
            }
        };
        obj.finish()?;
        plans.push(NativeNetworkNamespacePlan {
            tag: tag.into_boxed_str(),
            kind,
        });
        tag_paths.push(tag_path);
    }
    Ok((plans, tag_paths))
}

/// Requested protocol mode in `general.systemProxy.protocol`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeSystemProxyProtocol {
    #[default]
    Auto,
    Http,
    Socks,
}

/// Concrete OS system-proxy mode selected from `protocol` and target inbound capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSystemProxyTargetKind {
    Http,
    Socks,
}

/// Validated `general.systemProxy` runtime plan (`L321-333`, `L06-07`, `L04-06`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeSystemProxyPlan {
    inbound_tag: String,
    endpoint: SocketAddr,
    target_kind: NativeSystemProxyTargetKind,
    bypass: Option<Vec<String>>,
    auth_configured: bool,
}

impl NativeSystemProxyPlan {
    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    #[must_use]
    pub const fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    #[must_use]
    pub const fn target_kind(&self) -> NativeSystemProxyTargetKind {
        self.target_kind
    }

    #[must_use]
    pub fn bypass(&self) -> Option<&[String]> {
        self.bypass.as_deref()
    }

    #[must_use]
    pub const fn auth_configured(&self) -> bool {
        self.auth_configured
    }

    pub(super) fn from_tun_http_proxy(
        inbound_tag: String,
        endpoint: SocketAddr,
        bypass: Option<Vec<String>>,
    ) -> Self {
        Self {
            inbound_tag,
            endpoint,
            target_kind: NativeSystemProxyTargetKind::Http,
            bypass,
            auth_configured: false,
        }
    }
}

#[derive(Debug, Default)]
pub(super) enum PendingSystemProxy {
    #[default]
    Disabled,
    Enabled {
        path: String,
        protocol_path: String,
        inbound: String,
        protocol: NativeSystemProxyProtocol,
        bypass: Option<Vec<String>>,
    },
}

impl PendingSystemProxy {
    pub(super) fn parse(
        mut obj: JsonObject,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
        let inbound_path = obj.field_path("inbound");
        let inbound_present = obj.get_exact("inbound").is_some();
        let inbound = optional_string(&mut obj, "inbound")?;
        let protocol_path = obj.field_path("protocol");
        let protocol_present = obj.get_exact("protocol").is_some();
        let protocol = match optional_string(&mut obj, "protocol")?.as_deref() {
            None | Some("auto") => NativeSystemProxyProtocol::Auto,
            Some("http") => NativeSystemProxyProtocol::Http,
            Some("socks") => NativeSystemProxyProtocol::Socks,
            Some(_) => {
                return Err(invalid(
                    &protocol_path,
                    "systemProxy protocol must be auto, http, or socks",
                ));
            }
        };
        let bypass_path = obj.field_path("bypass");
        let bypass = if obj.get_exact("bypass").is_some() {
            let items = take_array(&mut obj, "bypass")?;
            let mut list = Vec::with_capacity(items.len());
            for (index, item) in items.into_iter().enumerate() {
                let item_path = format!("{bypass_path}[{index}]");
                let text = super::rules::string(item, &item_path)?;
                if text.trim().is_empty()
                    || text.contains('\0')
                    || text.contains('\r')
                    || text.contains('\n')
                {
                    return Err(invalid(
                        item_path,
                        "systemProxy bypass entry must be a non-empty single-line string",
                    ));
                }
                list.push(text);
            }
            Some(list)
        } else {
            None
        };
        obj.finish()?;

        if !enabled {
            if inbound_present {
                warnings.push(ConfigWarning {
                    path: inbound_path,
                    message: "systemProxy is disabled".into(),
                });
            }
            if protocol_present {
                warnings.push(ConfigWarning {
                    path: protocol_path,
                    message: "systemProxy is disabled".into(),
                });
            }
            if bypass.is_some() {
                warnings.push(ConfigWarning {
                    path: bypass_path,
                    message: "systemProxy is disabled".into(),
                });
            }
            return Ok(Self::Disabled);
        }

        let Some(inbound) = inbound else {
            return Err(ConfigError::new(
                inbound_path,
                crate::ConfigErrorKind::MissingField {
                    field: "inbound".to_owned(),
                },
            ));
        };
        if inbound.trim().is_empty() {
            return Err(invalid(
                inbound_path,
                "systemProxy inbound tag must be non-empty",
            ));
        }
        Ok(Self::Enabled {
            path: inbound_path,
            protocol_path,
            inbound,
            protocol,
            bypass,
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "systemProxy validator checks TUN conflict, target inbound capability, loopback binding, auth warnings, and OS protocol rules"
    )]
    pub fn finish_for_host(
        self,
        inbounds: &[InboundHandlerPlan],
        any_tun_platform_http_proxy: bool,
        is_windows: bool,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Option<NativeSystemProxyPlan>, ConfigError> {
        let Self::Enabled {
            path,
            protocol_path,
            inbound: inbound_tag,
            protocol,
            bypass,
        } = self
        else {
            return Ok(None);
        };

        if any_tun_platform_http_proxy {
            return Err(invalid(
                &path,
                "general.systemProxy cannot be enabled when tun.settings.platform.httpProxy is enabled",
            ));
        }

        let Some(inbound) = inbounds.iter().find(|candidate| candidate.tag() == inbound_tag) else {
            return Err(invalid(
                &path,
                "systemProxy inbound tag does not reference any configured inbound",
            ));
        };

        if !inbound.has_listener() {
            return Err(invalid(
                &path,
                "systemProxy inbound must expose a host-reachable physical TCP listener",
            ));
        }

        if let Some(stream) = inbound.stream() {
            let is_plain_tcp = stream.network() == StreamNetwork::Tcp
                && stream.tcp_header().is_none()
                && matches!(stream.security(), StreamSecurityPlan::None);
            if !is_plain_tcp {
                return Err(invalid(
                    &path,
                    "systemProxy inbound must use plaintext TCP without TLS, REALITY, or tunnel transport",
                ));
            }
        }

        let endpoint = match select_host_reachable_tcp_endpoint(inbound) {
            Ok(ep) => ep,
            Err(msg) => return Err(invalid(&path, msg)),
        };

        let (target_kind, auth_configured) = match inbound.protocol() {
            InboundProtocolPlan::Http(http) => {
                if protocol == NativeSystemProxyProtocol::Socks {
                    return Err(invalid(
                        &protocol_path,
                        "HTTP inbound cannot be used with systemProxy protocol \"socks\"",
                    ));
                }
                (
                    NativeSystemProxyTargetKind::Http,
                    http.total_user_count() > 0 || http.auth_required(),
                )
            }
            InboundProtocolPlan::Mixed(mixed) => {
                let kind = match protocol {
                    NativeSystemProxyProtocol::Auto | NativeSystemProxyProtocol::Http => {
                        NativeSystemProxyTargetKind::Http
                    }
                    NativeSystemProxyProtocol::Socks => {
                        if is_windows {
                            return Err(invalid(
                                &protocol_path,
                                "Windows system proxy only supports HTTP proxy URLs; use protocol \"auto\" or \"http\" for mixed inbounds",
                            ));
                        }
                        if !mixed.socks().versions().v5 {
                            return Err(invalid(
                                &path,
                                "system SOCKS proxy requires SOCKS5 support",
                            ));
                        }
                        NativeSystemProxyTargetKind::Socks
                    }
                };
                (
                    kind,
                    mixed.socks().total_user_count() > 0 || mixed.auth_required(),
                )
            }
            InboundProtocolPlan::Socks(socks) => {
                if protocol == NativeSystemProxyProtocol::Http {
                    return Err(invalid(
                        &protocol_path,
                        "SOCKS inbound cannot be used with systemProxy protocol \"http\"",
                    ));
                }
                if is_windows {
                    return Err(invalid(
                        &path,
                        "Windows system proxy only supports HTTP proxy URLs and rejects pure SOCKS inbounds; use a mixed or http inbound",
                    ));
                }
                if !socks.versions().v5 {
                    return Err(invalid(
                        &path,
                        "system SOCKS proxy requires SOCKS5 support",
                    ));
                }
                (
                    NativeSystemProxyTargetKind::Socks,
                    socks.total_user_count() > 0 || socks.auth() != SocksAuthPlan::NoAuth,
                )
            }
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => {
                return Err(invalid(
                    &path,
                    "systemProxy inbound protocol must be http, mixed, or socks",
                ));
            }
        };

        if auth_configured {
            warnings.push(ConfigWarning {
                path,
                message: "systemProxy target inbound enables authentication, which OS system proxy settings do not supply".into(),
            });
        }

        let _ = StreamPlan::is_plain_tcp_marker_unused;
        Ok(Some(NativeSystemProxyPlan {
            inbound_tag,
            endpoint,
            target_kind,
            bypass,
            auth_configured,
        }))
    }
}

trait StreamPlanMarker {
    fn is_plain_tcp_marker_unused(&self) {}
}
impl StreamPlanMarker for StreamPlan {}

fn normalize_system_proxy_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    }
}

fn candidate_rank(raw_ip: IpAddr) -> u8 {
    match raw_ip.to_canonical() {
        IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST => 0,
        IpAddr::V4(v4) if v4.is_loopback() => 1,
        IpAddr::V4(v4) if v4.is_unspecified() => 2,
        IpAddr::V4(_) => 3,
        IpAddr::V6(v6) if v6 == Ipv6Addr::LOCALHOST => 4,
        IpAddr::V6(v6) if v6.is_unspecified() => 5,
        IpAddr::V6(_) => 6,
    }
}

fn select_host_reachable_tcp_endpoint(
    inbound: &InboundHandlerPlan,
) -> Result<SocketAddr, &'static str> {
    let mut best: Option<(u8, SocketAddr)> = None;
    let mut skipped_isolated_netns = false;
    let primary_ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => Some(*ip),
        InboundListenPlan::Localhost | InboundListenPlan::Any => {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
    };
    if let (Some(raw_ip), Some(range)) = (primary_ip, inbound.ports().first())
        && range.from() != 0
    {
        if inbound.socket_options().netns.is_some() {
            skipped_isolated_netns = true;
        } else {
            let rank = candidate_rank(raw_ip);
            let addr = SocketAddr::new(normalize_system_proxy_ip(raw_ip), range.from());
            best = Some((rank, addr));
        }
    }
    for extra in inbound.additional_tcp_listeners() {
        if extra.address.port() == 0 {
            continue;
        }
        if extra.options.netns.is_some() {
            skipped_isolated_netns = true;
            continue;
        }
        let rank = candidate_rank(extra.address.ip());
        let addr = SocketAddr::new(normalize_system_proxy_ip(extra.address.ip()), extra.address.port());
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, addr));
        }
    }
    best.map(|(_, addr)| addr).ok_or(if skipped_isolated_netns {
        "systemProxy target inbound has no host-reachable TCP listener outside isolated netns"
    } else {
        "systemProxy inbound has no valid TCP socket address"
    })
}
