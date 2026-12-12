// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::security::{self, Role};
use super::xhttp::XhttpHttpVersion;
use super::xhttp_download;
use super::{
    empty_object, invalid, optional_bool, optional_string, required_string, take_object,
};
use crate::config::GeneralLimits;
use crate::grpc::GrpcPlan;
use crate::json::{JsonObject, field_path};
use crate::legacy_http::{LegacyHttpPlan, LegacyHttpVersions};
use crate::mkcp::{MkcpMode, MkcpObfsPlan, MkcpPlan};
use crate::quic::{QuicPacketSecurity, QuicPlan, UdpFakeHeaderPlan};
use crate::stream::NativeTransport;
use crate::ws::{is_protected_header, is_token};
use crate::{
    ConfigError, ConfigWarning, HttpUpgradePlan, StreamNetwork, StreamPlan, StreamSecurityPlan,
    WsPlan,
};

#[derive(Clone, Copy)]
pub(super) struct TransportDefaults {
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: super::NativeQuicGeneralPlan,
    pub(super) default_tcp_client_alpn: bool,
}

pub(super) fn parse(
    object: &mut JsonObject,
    role: Role<'_>,
    certificates: &mut Certificates<'_>,
    limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    dial: Option<xhttp_download::Dial<'_>>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<StreamPlan, ConfigError> {
    parse_with_default_tcp_client_alpn(
        object,
        role,
        certificates,
        TransportDefaults {
            limits,
            general_quic,
            default_tcp_client_alpn: true,
        },
        dial,
        warnings,
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "native transport compiler coordinates transport type dispatch, security parsing, XHTTP download legs, and shared registries"
)]
pub(super) fn parse_with_default_tcp_client_alpn(
    object: &mut JsonObject,
    role: Role<'_>,
    certificates: &mut Certificates<'_>,
    defaults: TransportDefaults,
    mut dial: Option<xhttp_download::Dial<'_>>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<StreamPlan, ConfigError> {
    let TransportDefaults {
        limits,
        general_quic,
        default_tcp_client_alpn,
    } = defaults;
    let transport_path = object.field_path("transport");
    let (kind, mut settings) = if let Some(mut transport) = take_object(object, "transport")? {
        let kind = required_string(&mut transport, "type")?;
        let settings = take_object(&mut transport, "settings")?
            .unwrap_or_else(|| empty_object(transport.field_path("settings")));
        transport.finish()?;
        (kind, settings)
    } else {
        (
            "tcp".to_owned(),
            empty_object(format!("{transport_path}.settings")),
        )
    };
    let inbound = matches!(role, Role::Server);
    let (network, legacy_http_versions) = match kind.as_str() {
        "tcp" => (StreamNetwork::Tcp, None),
        "ws" => (StreamNetwork::Ws, None),
        "httpupgrade" => (StreamNetwork::HttpUpgrade, None),
        "grpc" => (StreamNetwork::Grpc, None),
        "http" => {
            let (network, versions) = http_network(object, &mut settings, inbound)?;
            (network, Some(versions))
        }
        "mkcp" => (StreamNetwork::Mkcp, None),
        "quic" => (StreamNetwork::Quic, None),
        "xhttp" => (StreamNetwork::Xhttp, None),
        _ => {
            return Err(invalid(
                format!("{transport_path}.type"),
                "unsupported native VLESS transport",
            ));
        }
    };
    let security_settings = object.get_exact("security");
    let download = if network == StreamNetwork::Xhttp && !inbound {
        take_object(&mut settings, "download")?.map(|download| {
            (
                download,
                xhttp_download::capture(&settings),
                security_settings.cloned(),
            )
        })
    } else {
        None
    };
    let xhttp_version = (network == StreamNetwork::Xhttp)
        .then(|| super::xhttp::take_version(&mut settings, inbound, security_settings))
        .transpose()?;
    let pending_trusted_xff = if inbound
        && matches!(
            network,
            StreamNetwork::Ws
                | StreamNetwork::HttpUpgrade
                | StreamNetwork::Grpc
                | StreamNetwork::Http1
                | StreamNetwork::H2
                | StreamNetwork::Xhttp
        ) {
        settings
            .take_exact("trustedXForwardedFor")
            .map(|value| (value, settings.field_path("trustedXForwardedFor")))
    } else {
        None
    };
    if matches!(role, Role::Client(_, 0))
        && (matches!(network, StreamNetwork::Mkcp | StreamNetwork::Quic)
            || xhttp_version
                .is_some_and(|selection| selection.versions.includes(XhttpHttpVersion::H3)))
    {
        return Err(invalid(
            format!("{transport_path}.type"),
            "server.unixPath cannot be combined with UDP or QUIC transports",
        ));
    }
    let explicit_security_name = security_settings
        .and_then(|security| security.get("settings"))
        .is_some_and(|settings| settings.get("serverName").is_some());
    let default_fingerprint = dial.as_ref().and_then(|d| d.default_fingerprint);
    let dial_ref = dial.as_mut();
    let parent_unix_path = dial_ref
        .as_ref()
        .and_then(|d| d.parent_unix_path.clone());
    let parent_discovery = dial_ref
        .as_ref()
        .and_then(|d| d.parent_discovery.clone());
    let has_detour = dial
        .as_ref()
        .is_some_and(|d| d.parent_options.detour.is_some());
    let (security, handshake_timeout) =
        security::parse_with_default_tcp_client_alpn_and_fingerprint(
            object,
            role,
            security::StreamSecurityContext {
                network,
                xhttp_version,
                legacy_http_versions,
                default_tcp_client_alpn,
                default_fingerprint,
                has_detour,
            },
            certificates,
            dial.as_mut().map(|d| &mut *d.dns),
            warnings,
        )?;
    if (network == StreamNetwork::Quic
        || xhttp_version
            .is_some_and(|selection| selection.versions.includes(XhttpHttpVersion::H3)))
        && matches!(security, StreamSecurityPlan::None)
    {
        return Err(invalid(
            object.field_path("security"),
            "this carrier requires TLS or REALITY",
        ));
    }
    let authority = authority(role, &security, explicit_security_name);
    let layer = match network {
        StreamNetwork::Tcp => {
            let hdr = crate::tcp_header::parse_tcp_header(
                &mut settings,
                inbound,
                authority.as_deref(),
                warnings,
            )?;
            settings.finish()?;
            if hdr.is_some() && !matches!(security, StreamSecurityPlan::None) {
                return Err(invalid(
                    object.field_path("security"),
                    "TCP HTTP header obfuscation cannot be combined with TLS or REALITY",
                ));
            }
            NativeTransport::Tcp(hdr)
        }
        StreamNetwork::Ws => ws(settings, inbound, authority.as_deref(), warnings)?,
        StreamNetwork::HttpUpgrade => {
            http_upgrade(settings, inbound, authority.as_deref(), warnings)?
        }
        StreamNetwork::Grpc => grpc(settings, inbound, authority.as_deref(), limits, warnings)?,
        StreamNetwork::Http1 | StreamNetwork::H2 => legacy_http(
            settings,
            inbound,
            legacy_http_versions
                .ok_or_else(|| invalid(&transport_path, "missing parsed HTTP transport versions"))?,
            authority.as_deref(),
            warnings,
        )?,
        StreamNetwork::Mkcp => mkcp(settings)?,
        StreamNetwork::Quic => quic(
            settings,
            inbound,
            limits.max_streams_per_connection,
            limits.quic,
            general_quic,
            !inbound
                && matches!(
                    &security,
                    StreamSecurityPlan::Tls(tls)
                        if tls.fingerprint() == Some(crate::BrowserFingerprint::Chrome133)
                ),
            warnings,
        )?,
        StreamNetwork::Xhttp => NativeTransport::Xhttp(Box::new(super::xhttp::parse(
            settings,
            &super::xhttp::XhttpParseContext {
                inbound,
                versions: xhttp_version
                    .ok_or_else(|| invalid(&transport_path, "missing parsed XHTTP version"))?
                    .versions,
                reality: matches!(security, StreamSecurityPlan::Reality(_)),
                general_limits: limits,
                general_quic,
                sources: dial.as_ref().map(|d| d.parent.1),
                authority: authority.as_deref(),
                leg: if download.is_some() {
                    super::xhttp::Leg::IndependentUpload
                } else {
                    super::xhttp::Leg::SameEndpoint
                },
            },
            warnings,
        )?)),
    };
    let stream = StreamPlan::native(layer, security)
        .with_handshake_timeout_secs(handshake_timeout)
        .with_pending_trusted_xff(pending_trusted_xff);
    let Some((download, transport_input, security_input)) = download else {
        return Ok(stream);
    };
    let Role::Client(server, port) = role else {
        return Err(invalid(
            &transport_path,
            "XHTTP download is only supported on outbounds",
        ));
    };
    let xhttp_parent = stream
        .xhttp()
        .ok_or_else(|| invalid(&transport_path, "missing compiled XHTTP download parent"))?;
    let xhttp_ver = xhttp_version
        .ok_or_else(|| invalid(&transport_path, "missing compiled XHTTP version selector"))?;
    let mut dial_ctx =
        dial.ok_or_else(|| invalid(&transport_path, "missing outbound XHTTP dial context"))?;
    let download = xhttp_download::parse(
        download,
        xhttp_download::Main {
            server,
            port,
            unix_path: parent_unix_path.as_deref(),
            discovery: parent_discovery.as_ref(),
            security: stream.security(),
            xhttp: xhttp_parent,
            version: xhttp_ver,
            security_input,
            transport_input,
        },
        &mut dial_ctx,
        certificates,
        limits,
        general_quic,
        warnings,
    )?;
    Ok(stream.with_xhttp_download(download))
}

fn http_network(
    object: &JsonObject,
    settings: &mut JsonObject,
    inbound: bool,
) -> Result<(StreamNetwork, LegacyHttpVersions), ConfigError> {
    let security = object
        .get_exact("security")
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str);
    let field = if inbound {
        "httpVersions"
    } else {
        "httpVersion"
    };
    let path = settings.field_path(field);
    if inbound {
        return match settings.take_exact(field) {
            None => match security {
                None | Some("none") => Ok((StreamNetwork::H2, LegacyHttpVersions::H1AndH2)),
                _ => Ok((StreamNetwork::H2, LegacyHttpVersions::H2Only)),
            },
            Some(Value::Array(items)) => {
                if items.is_empty() {
                    return Err(invalid(&path, "httpVersions must not be empty"));
                }
                let mut has_h1 = false;
                let mut has_h2 = false;
                for (idx, item) in items.into_iter().enumerate() {
                    let ep = format!("{path}[{idx}]");
                    let tok = super::rules::string(item, &ep)?;
                    match tok.as_str() {
                        "h1" => {
                            if has_h1 {
                                return Err(invalid(&ep, "duplicate HTTP version in httpVersions"));
                            }
                            has_h1 = true;
                        }
                        "h2" => {
                            if has_h2 {
                                return Err(invalid(&ep, "duplicate HTTP version in httpVersions"));
                            }
                            has_h2 = true;
                        }
                        _ => {
                            return Err(invalid(&ep, "httpVersions entries must be \"h1\" or \"h2\""));
                        }
                    }
                }
                match (has_h1, has_h2) {
                    (true, false) => Ok((StreamNetwork::Http1, LegacyHttpVersions::H1Only)),
                    (false, true) => Ok((StreamNetwork::H2, LegacyHttpVersions::H2Only)),
                    (true, true) => Ok((StreamNetwork::H2, LegacyHttpVersions::H1AndH2)),
                    (false, false) => unreachable!("non-empty checked above"),
                }
            }
            Some(_) => Err(super::wrong_type(&path, "array")),
        };
    }
    let explicit = optional_string(settings, field)?;
    match explicit.as_deref() {
        None | Some("auto") => match security {
            None | Some("none") => Ok((StreamNetwork::Http1, LegacyHttpVersions::H1Only)),
            Some("reality") => Ok((StreamNetwork::H2, LegacyHttpVersions::H2Only)),
            _ => Ok((StreamNetwork::H2, LegacyHttpVersions::H1AndH2)),
        },
        Some("h1") => Ok((StreamNetwork::Http1, LegacyHttpVersions::H1Only)),
        Some("h2") => Ok((StreamNetwork::H2, LegacyHttpVersions::H2Only)),
        Some(_) => Err(invalid(
            &path,
            "httpVersion must be \"auto\", \"h1\", or \"h2\"",
        )),
    }
}

pub(super) fn authority(
    role: Role<'_>,
    security: &StreamSecurityPlan,
    explicit_name: bool,
) -> Option<String> {
    let Role::Client(address, port) = role else {
        return None;
    };
    if explicit_name {
        match security {
            StreamSecurityPlan::Tls(tls) => return tls.server_name().map(authority_label),
            StreamSecurityPlan::Reality(crate::RealityPlan::Client(reality)) => {
                return Some(reality.server_name().to_owned());
            }
            _ => {}
        }
    }
    if port == 0 {
        return Some("localhost".to_owned());
    }
    let host = authority_label(&address.as_text());
    let default_port = if matches!(security, StreamSecurityPlan::None) {
        80
    } else {
        443
    };
    if port == default_port {
        Some(host)
    } else {
        Some(format!("{host}:{port}"))
    }
}

fn authority_label(address: &str) -> String {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => address.to_owned(),
    }
}

pub(crate) fn normalize_authority(value: &str, path: &str) -> Result<String, ConfigError> {
    let invalid_authority = || invalid(path, "invalid HTTP authority");
    let (host, port) = if let Some(bracketed) = value.strip_prefix('[') {
        let (ip, suffix) = bracketed.split_once(']').ok_or_else(invalid_authority)?;
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid_authority());
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(invalid_authority)?)
        };
        (ip, port)
    } else if value.parse::<std::net::Ipv6Addr>().is_ok() {
        (value, None)
    } else {
        value
            .rsplit_once(':')
            .map_or((value, None), |(name, port)| (name, Some(port)))
    };
    let host = if let Ok(ip) = host.parse::<IpAddr>() {
        authority_label(&ip.to_string())
    } else {
        super::security::hostname(host, path)?
    };
    if let Some(port) = port {
        if !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().ok().is_none_or(|port| port == 0)
        {
            return Err(invalid_authority());
        }
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host)
    }
}

fn ws(
    settings: JsonObject,
    inbound: bool,
    authority: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTransport, ConfigError> {
    WsPlan::from_native(settings, inbound, authority, warnings).map(NativeTransport::Ws)
}

fn http_upgrade(
    settings: JsonObject,
    inbound: bool,
    authority: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTransport, ConfigError> {
    HttpUpgradePlan::from_native(settings, inbound, authority, warnings)
        .map(NativeTransport::HttpUpgrade)
}

fn grpc(
    settings: JsonObject,
    inbound: bool,
    authority: Option<&str>,
    limits: GeneralLimits,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTransport, ConfigError> {
    GrpcPlan::from_native(settings, inbound, authority, limits, warnings).map(NativeTransport::Grpc)
}

fn legacy_http(
    settings: JsonObject,
    inbound: bool,
    versions: LegacyHttpVersions,
    authority: Option<&str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTransport, ConfigError> {
    let plan = LegacyHttpPlan::from_native(settings, inbound, versions, authority, warnings)?;
    Ok(if versions == LegacyHttpVersions::H1Only {
        NativeTransport::Http1(plan)
    } else {
        NativeTransport::H2(plan)
    })
}

fn optional_u32_range(
    settings: &mut JsonObject,
    field: &str,
    default: u32,
    min: u32,
    max: u32,
    reason: &'static str,
) -> Result<u32, ConfigError> {
    let Some(value) = settings.take_exact(field) else {
        return Ok(default);
    };
    let path = settings.field_path(field);
    let parsed = super::integer(&path, &value)?;
    u32::try_from(parsed)
        .ok()
        .filter(|n| (*n >= min) && (*n <= max))
        .ok_or_else(|| invalid(path, reason))
}

fn parse_udp_fake_header(
    settings: &mut JsonObject,
    allow_dns: bool,
) -> Result<UdpFakeHeaderPlan, ConfigError> {
    let Some(mut header) = take_object(settings, "header")? else {
        return Ok(UdpFakeHeaderPlan::None);
    };
    let kind = optional_string(&mut header, "type")?.unwrap_or_else(|| "none".to_owned());
    let plan = match kind.as_str() {
        "none" => UdpFakeHeaderPlan::None,
        "srtp" => UdpFakeHeaderPlan::Srtp,
        "utp" => UdpFakeHeaderPlan::Utp,
        "wechat-video" => UdpFakeHeaderPlan::WechatVideo,
        "dtls" => UdpFakeHeaderPlan::Dtls,
        "wireguard" => UdpFakeHeaderPlan::Wireguard,
        "dns" if allow_dns => {
            let domain =
                optional_string(&mut header, "domain")?.unwrap_or_else(|| "www.baidu.com".to_owned());
            let domain_path = header.field_path("domain");
            let wire_header = UdpFakeHeaderPlan::encode_dns_wire_header(&domain, &domain_path)?;
            UdpFakeHeaderPlan::Dns {
                domain: domain.into_boxed_str(),
                wire_header,
            }
        }
        _ => {
            return Err(invalid(
                header.field_path("type"),
                "unsupported UDP packet header type",
            ));
        }
    };
    if kind != "dns" && header.get_exact("domain").is_some() {
        return Err(invalid(
            header.field_path("domain"),
            "header.domain is only valid when header.type is dns",
        ));
    }
    header.finish()?;
    Ok(plan)
}

fn parse_mkcp_obfs(settings: &mut JsonObject) -> Result<MkcpObfsPlan, ConfigError> {
    let Some(mut obfs) = take_object(settings, "obfs")? else {
        return Ok(MkcpObfsPlan::None);
    };
    let kind = optional_string(&mut obfs, "type")?.unwrap_or_else(|| "none".to_owned());
    match kind.as_str() {
        "none" => {
            if obfs.take_exact("password").is_some() {
                return Err(invalid(
                    obfs.field_path("password"),
                    "obfs.password is forbidden when obfs.type is none",
                ));
            }
            obfs.finish()?;
            Ok(MkcpObfsPlan::None)
        }
        "salamander" => {
            let password = optional_string(&mut obfs, "password")?.map(Zeroizing::new).ok_or_else(|| {
                invalid(
                    obfs.field_path("password"),
                    "salamander obfs requires a password",
                )
            })?;
            if password.len() < 4 || password.len() > 1024 {
                return Err(invalid(
                    obfs.field_path("password"),
                    "salamander obfs password must be 4 to 1024 UTF-8 bytes",
                ));
            }
            obfs.finish()?;
            Ok(MkcpObfsPlan::Salamander { password })
        }
        _ => Err(invalid(
            obfs.field_path("type"),
            "supported mKCP obfs types are none and salamander",
        )),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "mKCP transport parser validates encryption, seed, obfuscation, fake header, and MTU/window bounds in one pass"
)]
fn mkcp(mut settings: JsonObject) -> Result<NativeTransport, ConfigError> {
    let seed = optional_string(&mut settings, "seed")?.map(Zeroizing::new);
    let scheme = optional_string(&mut settings, "packetEncryption")?;
    let (mode, resolved_seed, enc_overhead) = match (scheme.as_deref(), seed) {
        (None, None) => (MkcpMode::Legacy, None, 6_usize),
        (None, Some(s)) => {
            if s.is_empty() {
                return Err(invalid(
                    settings.field_path("seed"),
                    "mKCP seed cannot be empty when packetEncryption is omitted",
                ));
            }
            if s.len() > 1024 {
                return Err(invalid(
                    settings.field_path("seed"),
                    "mKCP seed must be 1 to 1024 UTF-8 bytes",
                ));
            }
            (MkcpMode::Legacy, Some(s), 28_usize)
        }
        (Some("aes-128-gcm"), Some(s)) if !s.is_empty() => {
            if s.len() > 1024 {
                return Err(invalid(
                    settings.field_path("seed"),
                    "mKCP seed must be 1 to 1024 UTF-8 bytes",
                ));
            }
            (MkcpMode::Legacy, Some(s), 28_usize)
        }
        (Some("aes-128-gcm"), _) => {
            return Err(invalid(
                settings.field_path("seed"),
                "mKCP aes-128-gcm requires a non-empty seed",
            ));
        }
        (Some("legacyXor"), s) => {
            if s.as_deref().is_some_and(|v| !v.is_empty()) {
                return Err(invalid(
                    settings.field_path("seed"),
                    "mKCP legacyXor cannot use a non-empty seed",
                ));
            }
            (MkcpMode::Legacy, None, 6_usize)
        }
        (Some("none"), s) => {
            if s.as_deref().is_some_and(|v| !v.is_empty()) {
                return Err(invalid(
                    settings.field_path("seed"),
                    "mKCP none encryption cannot use a non-empty seed",
                ));
            }
            (MkcpMode::Bare, None, 0_usize)
        }
        (Some(_), _) => {
            return Err(invalid(
                settings.field_path("packetEncryption"),
                "unsupported mKCP packet encryption",
            ));
        }
    };
    let header = parse_udp_fake_header(&mut settings, true)?;
    let obfs = parse_mkcp_obfs(&mut settings)?;
    let mtu = u16::try_from(optional_u32_range(
        &mut settings,
        "mtu",
        1350,
        576,
        1460,
        "mKCP MTU must be 576 to 1460",
    )?)
    .map_err(|_| invalid(settings.field_path("mtu"), "mKCP MTU must be 576 to 1460"))?;
    let tti = u16::try_from(optional_u32_range(
        &mut settings,
        "ttiMs",
        50,
        10,
        1000,
        "mKCP ttiMs must be 10 to 1000 ms",
    )?)
    .map_err(|_| {
        invalid(
            settings.field_path("ttiMs"),
            "mKCP ttiMs must be 10 to 1000 ms",
        )
    })?;
    let uplink_capacity_mbps = optional_u32_range(
        &mut settings,
        "uplinkCapacityMBps",
        5,
        1,
        u32::MAX,
        "mKCP uplinkCapacityMBps must be a positive integer",
    )?;
    let downlink_capacity_mbps = optional_u32_range(
        &mut settings,
        "downlinkCapacityMBps",
        20,
        1,
        u32::MAX,
        "mKCP downlinkCapacityMBps must be a positive integer",
    )?;
    let congestion = optional_bool(&mut settings, "congestion")?.unwrap_or(false);
    let mtu_u32 = u32::from(mtu);
    let read_buffer_bytes = optional_u32_range(
        &mut settings,
        "readBufferBytes",
        2_097_152,
        mtu_u32,
        u32::MAX,
        "mKCP readBufferBytes must be at least mtu",
    )?;
    let write_buffer_bytes = optional_u32_range(
        &mut settings,
        "writeBufferBytes",
        2_097_152,
        mtu_u32,
        u32::MAX,
        "mKCP writeBufferBytes must be at least mtu",
    )?;
    let cwnd_multiplier = optional_u32_range(
        &mut settings,
        "cwndMultiplier",
        1,
        1,
        u32::MAX,
        "mKCP cwndMultiplier must be at least 1",
    )?;
    let max_sending_window_bytes = optional_u32_range(
        &mut settings,
        "maxSendingWindowBytes",
        2_097_152,
        mtu_u32,
        u32::MAX,
        "mKCP maxSendingWindowBytes must be at least mtu",
    )?;
    let min_mtu = obfs.wire_len() + header.wire_len() + enc_overhead + 18;
    if usize::from(mtu) <= min_mtu {
        return Err(invalid(
            settings.field_path("mtu"),
            "mKCP MTU is too small for encapsulation overhead",
        ));
    }
    settings.finish()?;
    Ok(NativeTransport::Mkcp(MkcpPlan::from_native(
        crate::mkcp::NativeMkcpParams {
            mode,
            seed: resolved_seed,
            header,
            obfs,
            mtu,
            tti,
            uplink_capacity_mbps,
            downlink_capacity_mbps,
            congestion,
            read_buffer_bytes,
            write_buffer_bytes,
            cwnd_multiplier,
            max_sending_window_bytes,
        },
    )))
}

fn quic(
    mut settings: JsonObject,
    inbound: bool,
    max_streams_per_connection: u32,
    global_quic_limits: crate::config::GeneralQuicLimits,
    general_quic: super::NativeQuicGeneralPlan,
    chrome_parrot: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTransport, ConfigError> {
    if !inbound && chrome_parrot {
        let mask = super::quic::detect_chrome_parrot_overridden_quic_mask(&settings, false);
        if let Some(message) = super::quic::chrome_parrot_overridden_warning_message(mask) {
            warnings.push(ConfigWarning {
                path: settings.path().to_owned(),
                message: message.into(),
            });
        }
    }
    let congestion = take_object(&mut settings, "congestion")?
        .map(|obj| super::quic::parse_congestion(obj, true))
        .transpose()?
        .unwrap_or_default();
    let keep_alive_secs = optional_u32_range(
        &mut settings,
        "keepAliveSecs",
        15,
        0,
        u32::MAX,
        "QUIC keepAliveSecs must be a non-negative integer",
    )?;
    let max_idle_timeout_secs = optional_u32_range(
        &mut settings,
        "maxIdleTimeoutSecs",
        30,
        1,
        u32::MAX,
        "QUIC maxIdleTimeoutSecs must be a positive integer",
    )?;
    let windows = super::quic::parse_windows(&mut settings, global_quic_limits)?;
    let initial_packet_size_bytes = super::quic::parse_initial_packet_size(&mut settings)?;
    let max_incoming_streams = if inbound {
        optional_u32_range(
            &mut settings,
            "maxIncomingStreams",
            100,
            1,
            u32::MAX,
            "QUIC maxIncomingStreams must be a positive integer",
        )?
    } else {
        if settings.take_exact("maxIncomingStreams").is_some() {
            return Err(invalid(
                settings.field_path("maxIncomingStreams"),
                "maxIncomingStreams is only supported on inbound quic",
            ));
        }
        0
    };
    let disable_path_mtu_discovery =
        optional_bool(&mut settings, "disablePathMtuDiscovery")?.unwrap_or(false);
    let disable_stateless_reset = if inbound {
        optional_bool(&mut settings, "disableStatelessReset")?.unwrap_or(false)
    } else {
        if settings.take_exact("disableStatelessReset").is_some() {
            return Err(invalid(
                settings.field_path("disableStatelessReset"),
                "disableStatelessReset is only supported on inbound quic",
            ));
        }
        false
    };
    let gso = super::quic::parse_node_gso(&mut settings, general_quic)?;
    let (security, key) = parse_quic_packet_security(&mut settings, warnings)?;
    let header = parse_udp_fake_header(&mut settings, false)?;
    settings.finish()?;
    Ok(NativeTransport::Quic(QuicPlan::from_native(
        crate::quic::NativeQuicParams {
            security,
            key,
            header,
            keep_alive_secs,
            max_idle_timeout_secs,
            max_incoming_streams,
            disable_path_mtu_discovery,
            max_streams_per_connection,
            windows,
            congestion,
            initial_packet_size_bytes,
            gso,
            disable_stateless_reset,
        },
    )))
}

fn parse_quic_packet_security(
    settings: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(QuicPacketSecurity, Option<Zeroizing<String>>), ConfigError> {
    let mode =
        optional_string(settings, "packetEncryption")?.unwrap_or_else(|| "none".to_owned());
    let security = match mode.as_str() {
        "none" => QuicPacketSecurity::None,
        "aes-128-gcm" => QuicPacketSecurity::Aes128Gcm,
        "chacha20-poly1305" => QuicPacketSecurity::ChaCha20Poly1305,
        _ => {
            return Err(invalid(
                settings.field_path("packetEncryption"),
                "unsupported QUIC packet encryption",
            ));
        }
    };
    let key = optional_string(settings, "key")?.map(Zeroizing::new);
    if security == QuicPacketSecurity::None {
        if key.is_some() {
            return Err(invalid(
                settings.field_path("key"),
                "QUIC key cannot be set when packetEncryption is none",
            ));
        }
    } else {
        let Some(ref secret) = key else {
            return Err(invalid(
                settings.field_path("key"),
                "QUIC key is required when packetEncryption is enabled",
            ));
        };
        if secret.len() > 1024 {
            return Err(invalid(
                settings.field_path("key"),
                "QUIC key must not exceed 1024 UTF-8 bytes",
            ));
        }
        if secret.is_empty() {
            warnings.push(ConfigWarning {
                path: settings.field_path("key"),
                message: Cow::Borrowed(
                    "high severity: empty QUIC packetEncryption key derives a fixed public obfuscation key without confidentiality",
                ),
            });
        }
    }
    Ok((security, key))
}

pub(super) struct NativeHttpFields {
    pub(super) fields: Map<String, Value>,
    pub(super) inbound_hosts: Vec<String>,
    pub(super) outbound_headers: std::collections::BTreeMap<String, Vec<String>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "shared HTTP transport field parser validates path, inbound/outbound host lists, and custom headers together"
)]
pub(super) fn http_fields(
    settings: &mut JsonObject,
    inbound: bool,
    authority: Option<&str>,
) -> Result<NativeHttpFields, ConfigError> {
    let mut fields = Map::new();
    let mut inbound_hosts = Vec::new();
    let mut outbound_headers = std::collections::BTreeMap::new();
    if let Some(path) = optional_string(settings, "path")? {
        if !path.starts_with('/') {
            return Err(invalid(
                settings.field_path("path"),
                "expected an HTTP origin-form path",
            ));
        }
        fields.insert("path".to_owned(), path.into());
    }
    if inbound {
        if let Some(value) = settings.take_exact("host") {
            let path = settings.field_path("host");
            let mut seen = HashSet::new();
            let raw_hosts = match value {
                Value::String(s) => vec![s],
                Value::Array(items) if !items.is_empty() => items
                    .into_iter()
                    .enumerate()
                    .map(|(index, item)| match item {
                        Value::String(s) => Ok(s),
                        _ => Err(invalid(
                            format!("{path}[{index}]"),
                            "expected a host string",
                        )),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Value::Array(_) => {
                    return Err(invalid(&path, "HTTP host array must be nonempty"));
                }
                _ => {
                    return Err(invalid(
                        &path,
                        "expected a string or nonempty array of host strings",
                    ));
                }
            };
            for (index, item) in raw_hosts.into_iter().enumerate() {
                let item_path = if inbound_hosts.is_empty() && index == 0 {
                    path.clone()
                } else {
                    format!("{path}[{index}]")
                };
                if item.is_empty() {
                    return Err(invalid(&item_path, "HTTP host must be non-empty"));
                }
                let normalized = normalize_authority(&item, &item_path)?;
                if !seen.insert(normalized.to_ascii_lowercase()) {
                    return Err(invalid(&item_path, "duplicate XHTTP host"));
                }
                inbound_hosts.push(normalized);
            }
            if let Some(first) = inbound_hosts.first() {
                fields.insert("host".to_owned(), first.clone().into());
            }
        } else if let Some(host) = authority {
            if host.is_empty() {
                return Err(invalid(
                    settings.field_path("host"),
                    "HTTP host must be non-empty",
                ));
            }
            let normalized = normalize_authority(host, &settings.field_path("host"))?;
            fields.insert("host".to_owned(), normalized.clone().into());
            inbound_hosts.push(normalized);
        }
    } else if let Some(host) =
        optional_string(settings, "host")?.or_else(|| authority.map(str::to_owned))
    {
        if host.is_empty() {
            return Err(invalid(
                settings.field_path("host"),
                "HTTP host must be non-empty",
            ));
        }
        fields.insert(
            "host".to_owned(),
            normalize_authority(&host, &settings.field_path("host"))?.into(),
        );
    }
    if !inbound && let Some(value) = settings.take_exact("headers") {
        let path = settings.field_path("headers");
        let Value::Object(values) = value else {
            return Err(invalid(&path, "expected a header object"));
        };
        let mut seen = HashSet::new();
        let mut headers = Map::new();
        for (key, value) in values {
            let path = field_path(&path, &key);
            if key.is_empty()
                || !key.bytes().all(is_token)
                || is_protected_header(&key)
                || key.eq_ignore_ascii_case("host")
                || [
                    "te",
                    "trailer",
                    "proxy-connection",
                    "sec-websocket-extensions",
                ]
                .iter()
                .any(|reserved| key.eq_ignore_ascii_case(reserved))
                || !seen.insert(key.to_ascii_lowercase())
            {
                return Err(invalid(&path, "invalid, reserved or duplicate HTTP header"));
            }
            let multi = match value {
                Value::String(value) => vec![value],
                Value::Array(values) if !values.is_empty() => {
                    if key.eq_ignore_ascii_case("user-agent") && values.len() != 1 {
                        return Err(invalid(
                            &path,
                            "User-Agent header accepts only a single string value",
                        ));
                    }
                    values
                        .into_iter()
                        .map(|item| match item {
                            Value::String(value) => Ok(value),
                            _ => Err(invalid(&path, "expected a string header value")),
                        })
                        .collect::<Result<Vec<_>, _>>()?
                }
                _ => {
                    return Err(invalid(
                        &path,
                        "expected a string or nonempty array of string header values",
                    ));
                }
            };
            for value in &multi {
                if value.trim_matches([' ', '\t']) != value
                    || value
                        .bytes()
                        .any(|byte| byte != b'\t' && byte.is_ascii_control())
                {
                    return Err(invalid(&path, "invalid HTTP header value"));
                }
            }
            if let Some(first) = multi.first() {
                headers.insert(key.clone(), first.clone().into());
            }
            outbound_headers.insert(key, multi);
        }
        fields.insert("headers".to_owned(), headers.into());
    }
    Ok(NativeHttpFields {
        fields,
        inbound_hosts,
        outbound_headers,
    })
}
