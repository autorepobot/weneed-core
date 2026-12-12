// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::fmt;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::security::{
    ProxyOutboundSecurityOptions, RawProxyOutboundKind, Role, parse_proxy_outbound_security,
};
use super::{empty_object, invalid, optional_bool, optional_string, take_object};
use crate::handler::DirectDialSources;
use crate::json::{JsonObject, field_path};
use crate::ws::{is_protected_header, is_token};
use crate::{AddressPlan, ConfigError, ConfigWarning, StreamPlan, StreamSecurityPlan};

/// Selected upstream HTTP CONNECT protocol version.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HttpProxyVersion {
    #[default]
    H1,
    H2,
}

/// Validated raw UTF-8 Basic authentication credentials for `protocol: "http"` outbound (`L1081`, `L03-01`).
#[derive(Clone, Eq, PartialEq)]
pub struct HttpBasicCredentials {
    username: String,
    password: Zeroizing<String>,
}

impl HttpBasicCredentials {
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for HttpBasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpBasicCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Validated `protocol: "http"` outbound plan (`L1074-1083`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpOutboundPlan {
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    http_version: HttpProxyVersion,
    auth: Option<HttpBasicCredentials>,
    headers: Vec<(String, String)>,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
}

impl HttpOutboundPlan {
    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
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
    pub const fn http_version(&self) -> HttpProxyVersion {
        self.http_version
    }

    #[must_use]
    pub const fn auth(&self) -> Option<&HttpBasicCredentials> {
        self.auth.as_ref()
    }

    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub const fn dial_sources(&self) -> DirectDialSources {
        self.dial_sources
    }
}

/// Selected SOCKS outbound protocol version (`L1090`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SocksOutboundVersion {
    V4,
    V4a,
    #[default]
    V5,
}

/// UDP encapsulation mode for SOCKS5 outbounds (`L1093`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SocksUdpEncoding {
    #[default]
    Native,
    SingUotV1,
    SingUotV2,
}

/// Validated `protocol: "socks"` outbound plan (`L1084-1094`).
#[derive(Clone, Eq, PartialEq)]
pub struct SocksOutboundPlan {
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    version: SocksOutboundVersion,
    username: Option<String>,
    password: Option<Zeroizing<String>>,
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: Option<SocksUdpEncoding>,
    udp_association_mode: super::tun::UdpAssociationMode,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
}

impl fmt::Debug for SocksOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("unix_path", &self.unix_path)
            .field("discovery", &self.discovery)
            .field("version", &self.version)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("tcp_relay", &self.tcp_relay)
            .field("udp_relay", &self.udp_relay)
            .field("udp_encoding", &self.udp_encoding)
            .field("udp_association_mode", &self.udp_association_mode)
            .field("domain_resolver", &self.domain_resolver)
            .field("dial_sources", &self.dial_sources)
            .finish()
    }
}

impl SocksOutboundPlan {
    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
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
    pub const fn version(&self) -> SocksOutboundVersion {
        self.version
    }

    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    #[must_use]
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref().map(String::as_str)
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
    pub const fn udp_encoding(&self) -> Option<SocksUdpEncoding> {
        self.udp_encoding
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> super::tun::UdpAssociationMode {
        self.udp_association_mode
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub const fn dial_sources(&self) -> DirectDialSources {
        self.dial_sources
    }
}

fn reject_forbidden_tunnel_fields(object: &mut JsonObject, protocol: &str) -> Result<(), ConfigError> {
    if object.get_exact("transport").is_some() {
        return Err(invalid(
            object.field_path("transport"),
            if protocol == "http" {
                "transport is forbidden on http outbound"
            } else {
                "transport is forbidden on socks outbound"
            },
        ));
    }
    if object
        .get_exact("multiplex")
        .is_some_and(|val| !val.is_null())
    {
        return Err(invalid(
            object.field_path("multiplex"),
            "multiplex is not supported on http or socks outbounds",
        ));
    }
    Ok(())
}

type ParsedOutboundServer = (
    AddressPlan,
    u16,
    Option<Box<str>>,
    Option<crate::ServerDiscoveryPlan>,
);

fn parse_outbound_server(
    object: &mut JsonObject,
    tun_platform: crate::TunHostPlatform,
) -> Result<ParsedOutboundServer, ConfigError> {
    let parsed = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        None,
        tun_platform,
    )?;
    match parsed.endpoint {
        crate::OutboundServerEndpointPlan::Unix { path, .. } => Ok((
            AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            0,
            Some(path),
            None,
        )),
        crate::OutboundServerEndpointPlan::Tcp {
            address,
            port,
            discovery,
        } => Ok((address, port, None, discovery)),
    }
}

pub(super) fn http_outbound(
    object: &mut JsonObject,
    ctx: &mut super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<(HttpOutboundPlan, Option<StreamPlan>, Option<u64>), ConfigError> {
    let super::outbounds::OutboundSecurityCtx {
        certificates,
        dns,
        domain_resolver,
        dial_sources,
        default_fingerprint,
        has_detour,
        tun_platform,
        warnings,
        ..
    } = ctx;
    let domain_resolver = *domain_resolver;
    let dial_sources = *dial_sources;
    let default_fingerprint = *default_fingerprint;
    let has_detour = *has_detour;
    let tun_platform = *tun_platform;
    reject_forbidden_tunnel_fields(object, "http")?;
    let (address, port, unix_path, discovery) = parse_outbound_server(object, tun_platform)?;
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| empty_object(object.field_path("settings")));
    let version_path = settings.field_path("httpVersion");
    let http_version = match optional_string(&mut settings, "httpVersion")?.as_deref() {
        None | Some("h1") => HttpProxyVersion::H1,
        Some("h2") => HttpProxyVersion::H2,
        Some(_) => {
            return Err(invalid(version_path, "http outbound httpVersion must be h1 or h2"));
        }
    };
    let auth = take_http_basic_credentials(&mut settings)?;
    let headers = take_http_connect_headers(&mut settings)?;
    settings.finish()?;

    let (stream, handshake_timeout) = parse_proxy_outbound_security(
        object,
        Role::Client(&address, port),
        ProxyOutboundSecurityOptions {
            kind: RawProxyOutboundKind::Http {
                h2: http_version == HttpProxyVersion::H2,
            },
            default_fingerprint,
            has_detour,
        },
        certificates,
        dns,
        warnings,
    )?;

    Ok((
        HttpOutboundPlan {
            address,
            port,
            unix_path,
            discovery,
            http_version,
            auth,
            headers,
            domain_resolver,
            dial_sources,
        },
        stream,
        handshake_timeout,
    ))
}

fn take_http_basic_credentials(
    settings: &mut JsonObject,
) -> Result<Option<HttpBasicCredentials>, ConfigError> {
    let user_path = settings.field_path("username");
    let pass_path = settings.field_path("password");
    let username = take_exact_string(settings, "username")?;
    let password = take_exact_string(settings, "password")?;
    match (username, password) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(invalid(
            pass_path,
            "http outbound password is required when username is set",
        )),
        (None, Some(_)) => Err(invalid(
            user_path,
            "http outbound username is required when password is set",
        )),
        (Some(user), Some(pass)) => {
            if user.is_empty() && pass.is_empty() {
                return Err(invalid(
                    user_path,
                    "http outbound username and password cannot both be empty",
                ));
            }
            if user.contains(':') {
                return Err(invalid(
                    user_path,
                    "http outbound username cannot contain ':'",
                ));
            }
            if user.bytes().any(|b| b <= 0x1F || b == 0x7F) {
                return Err(invalid(
                    user_path,
                    "http outbound username cannot contain ASCII control characters",
                ));
            }
            if pass.bytes().any(|b| b <= 0x1F || b == 0x7F) {
                return Err(invalid(
                    pass_path,
                    "http outbound password cannot contain ASCII control characters",
                ));
            }
            Ok(Some(HttpBasicCredentials {
                username: user,
                password: Zeroizing::new(pass),
            }))
        }
    }
}

fn take_exact_string(object: &mut JsonObject, field: &str) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(ConfigError::new(
            path,
            crate::ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_http_connect_headers(settings: &mut JsonObject) -> Result<Vec<(String, String)>, ConfigError> {
    let Some(value) = settings.take_exact("headers") else {
        return Ok(Vec::new());
    };
    let path = settings.field_path("headers");
    let Value::Object(map) = value else {
        return Err(invalid(&path, "expected an HTTP header object"));
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (name, raw_val) in map {
        let entry_path = field_path(&path, &name);
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(is_token)
            || is_protected_header(&name)
            || matches!(
                lower.as_str(),
                "host"
                    | "proxy-authorization"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "content-length"
                    | "upgrade"
            )
            || !seen.insert(lower)
        {
            return Err(invalid(
                &entry_path,
                "invalid, reserved or duplicate HTTP header",
            ));
        }
        let values: Vec<String> = match raw_val {
            Value::String(v) => vec![v],
            Value::Array(items) => {
                if items.is_empty() {
                    return Err(invalid(
                        &entry_path,
                        "HTTP header value array must be non-empty",
                    ));
                }
                items
                    .into_iter()
                    .enumerate()
                    .map(|(idx, item)| match item {
                        Value::String(v) => Ok(v),
                        _ => Err(invalid(
                            format!("{entry_path}[{idx}]"),
                            "expected a string header value",
                        )),
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
            _ => {
                return Err(invalid(
                    &entry_path,
                    "expected a string or non-empty string array header value",
                ));
            }
        };
        for v in values {
            if v.trim_matches([' ', '\t']) != v
                || v.bytes().any(|b| b != b'\t' && b.is_ascii_control())
            {
                return Err(invalid(&entry_path, "invalid HTTP header value"));
            }
            out.push((name.clone(), v));
        }
    }
    Ok(out)
}

#[allow(
    clippy::too_many_lines,
    reason = "native SOCKS outbound parser validates version, auth, UDP/UoT settings, and TLS security with shared registries in one pass"
)]
pub(super) fn socks_outbound(
    object: &mut JsonObject,
    ctx: &mut super::outbounds::OutboundSecurityCtx<'_, '_>,
) -> Result<(SocksOutboundPlan, Option<StreamPlan>, Option<u64>), ConfigError> {
    let super::outbounds::OutboundSecurityCtx {
        certificates,
        dns,
        domain_resolver,
        dial_sources,
        default_fingerprint,
        has_detour,
        tun_platform,
        warnings,
        ..
    } = ctx;
    let domain_resolver = *domain_resolver;
    let dial_sources = *dial_sources;
    let default_fingerprint = *default_fingerprint;
    let has_detour = *has_detour;
    let tun_platform = *tun_platform;
    reject_forbidden_tunnel_fields(object, "socks")?;
    let (address, port, unix_path, discovery) = parse_outbound_server(object, tun_platform)?;
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| empty_object(object.field_path("settings")));

    let version_path = settings.field_path("version");
    let version = match optional_string(&mut settings, "version")?.as_deref() {
        None | Some("5") => SocksOutboundVersion::V5,
        Some("4") => SocksOutboundVersion::V4,
        Some("4a") => SocksOutboundVersion::V4a,
        Some(_) => {
            return Err(invalid(
                version_path,
                "socks outbound version must be 4, 4a, or 5",
            ));
        }
    };

    let user_path = settings.field_path("username");
    let pass_path = settings.field_path("password");
    let raw_username = take_exact_string(&mut settings, "username")?;
    let raw_password = take_exact_string(&mut settings, "password")?;

    let (username, password) = match version {
        SocksOutboundVersion::V5 => match (raw_username, raw_password) {
            (None, None) => (None, None),
            (Some(_), None) => {
                return Err(invalid(
                    pass_path,
                    "SOCKS5 password is required when username is set",
                ));
            }
            (None, Some(_)) => {
                return Err(invalid(
                    user_path,
                    "SOCKS5 username is required when password is set",
                ));
            }
            (Some(user), Some(pass)) => {
                if user.is_empty() || user.len() > 255 {
                    return Err(invalid(
                        user_path,
                        "SOCKS5 username must be 1..=255 UTF-8 bytes",
                    ));
                }
                if pass.is_empty() || pass.len() > 255 {
                    return Err(invalid(
                        pass_path,
                        "SOCKS5 password must be 1..=255 UTF-8 bytes",
                    ));
                }
                (Some(user), Some(Zeroizing::new(pass)))
            }
        },
        SocksOutboundVersion::V4 | SocksOutboundVersion::V4a => {
            if let Some(pass) = raw_password
                && !pass.is_empty()
            {
                return Err(invalid(
                    pass_path,
                    "SOCKS4/4a does not support password authentication",
                ));
            }
            let user = match raw_username {
                Some(user) => {
                    if user.is_empty() || user.len() > 255 || user.contains('\0') {
                        return Err(invalid(
                            user_path,
                            "SOCKS4/4a username must be 1..=255 UTF-8 bytes without NUL",
                        ));
                    }
                    Some(user)
                }
                None => None,
            };
            (user, None)
        }
    };

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay_path = settings.field_path("udpRelay");
    let udp_relay_explicit = optional_bool(&mut settings, "udpRelay")?;
    if matches!(version, SocksOutboundVersion::V4 | SocksOutboundVersion::V4a)
        && udp_relay_explicit == Some(true)
    {
        return Err(invalid(
            udp_relay_path,
            "SOCKS4/4a does not support udpRelay",
        ));
    }
    let udp_relay = udp_relay_explicit.unwrap_or(version == SocksOutboundVersion::V5);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            udp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let enc_path = settings.field_path("udpEncoding");
    let udp_encoding_raw = take_exact_string(&mut settings, "udpEncoding")?;
    let explicit_udp_encoding = match udp_encoding_raw.as_deref() {
        None => None,
        Some("native") => Some(SocksUdpEncoding::Native),
        Some("sing-UoTv1") => Some(SocksUdpEncoding::SingUotV1),
        Some("sing-UoTv2") => Some(SocksUdpEncoding::SingUotV2),
        Some(_) => {
            return Err(invalid(
                &enc_path,
                "socks udpEncoding must be native, sing-UoTv1, or sing-UoTv2",
            ));
        }
    };
    if (!udp_relay || matches!(version, SocksOutboundVersion::V4 | SocksOutboundVersion::V4a))
        && explicit_udp_encoding.is_some()
    {
        return Err(invalid(
            &enc_path,
            "udpEncoding requires SOCKS5 with udpRelay enabled",
        ));
    }
    let udp_association_mode = super::tun::parse_udp_association_mode(
        &mut settings,
        udp_relay,
        matches!(version, SocksOutboundVersion::V4 | SocksOutboundVersion::V4a)
            .then_some("udpAssociationMode requires SOCKS5 with udpRelay enabled"),
        false,
        warnings,
    )?;
    settings.finish()?;

    let (stream, handshake_timeout) = parse_proxy_outbound_security(
        object,
        Role::Client(&address, port),
        ProxyOutboundSecurityOptions {
            kind: RawProxyOutboundKind::Socks,
            default_fingerprint,
            has_detour,
        },
        certificates,
        dns,
        warnings,
    )?;

    let encrypted = stream.as_ref().is_some_and(|s| {
        !matches!(s.security(), StreamSecurityPlan::None)
    });
    let udp_encoding = if udp_relay {
        match explicit_udp_encoding {
            Some(SocksUdpEncoding::Native) => {
                if unix_path.is_some() {
                    return Err(invalid(
                        enc_path,
                        "socks outbound with server.unixPath cannot use udpEncoding \"native\"; use \"sing-UoTv2\" or \"sing-UoTv1\"",
                    ));
                }
                if encrypted {
                    warnings.push(ConfigWarning {
                        path: enc_path,
                        message: "high severity: SOCKS5 native UDP ASSOCIATE sends UDP datagrams outside TLS/REALITY encryption".into(),
                    });
                }
                Some(SocksUdpEncoding::Native)
            }
            Some(enc) => Some(enc),
            None => {
                if unix_path.is_some() {
                    Some(SocksUdpEncoding::SingUotV2)
                } else if encrypted {
                    return Err(invalid(
                        enc_path,
                        "encrypted SOCKS5 outbound with udpRelay enabled must explicitly set udpEncoding (sing-UoTv2, sing-UoTv1, or native)",
                    ));
                } else {
                    Some(SocksUdpEncoding::Native)
                }
            }
        }
    } else {
        None
    };

    Ok((
        SocksOutboundPlan {
            address,
            port,
            unix_path,
            discovery,
            version,
            username,
            password,
            tcp_relay,
            udp_relay,
            udp_encoding,
            udp_association_mode,
            domain_resolver,
            dial_sources,
        },
        stream,
        handshake_timeout,
    ))
}
