// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};
use weneed_routing_core::DnsResolverId;

mod endpoint;

use super::certificates::Certificates;
use super::security::{self, Role};
use super::transport::authority;
use super::xhttp::{self, XhttpHttpVersion, XhttpVersions};
use super::OutboundDialExplicit;
use super::{invalid, optional_string, wrong_type};
use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::{
    AddressPlan, ConfigError, ConfigWarning, DirectDialSources, OutboundDialOptions, RealityPlan,
    OutboundServerEndpointPlan, StreamNetwork, StreamSecurityPlan, TunHostPlatform, XhttpMode,
    XhttpPlan,
};

/// A compiled independent HTTP download connection for one XHTTP outbound.
#[allow(
    clippy::struct_excessive_bools,
    reason = "four orthogonal download-leg inheritance and target-sharing flags derived from download overrides"
)]
#[derive(Debug)]
pub struct NativeXhttpDownloadPlan {
    pub endpoint: OutboundServerEndpointPlan,
    pub resolver: Option<DnsResolverId>,
    pub has_explicit_domain_resolver: bool,
    pub sources: DirectDialSources,
    pub dial_options: OutboundDialOptions,
    pub connect_timeout_secs: Option<u64>,
    pub handshake_timeout_secs: Option<u64>,
    /// Both legs can use the same resolution result before opening separate connections.
    pub shares_main_target: bool,
    /// `download` omitted explicit `headers` and implicitly inherits non-empty main headers.
    pub inherits_main_headers: bool,
    /// `download` omitted explicit `security` and implicitly inherits main `clientCert`.
    pub inherits_main_client_cert: bool,
    pub security: StreamSecurityPlan,
    pub transport: XhttpPlan,
}

pub(super) struct Dial<'a> {
    pub(super) dns: &'a mut super::dns::DnsReferences,
    pub(super) parent: (Option<DnsResolverId>, DirectDialSources),
    pub(super) parent_options: OutboundDialOptions,
    pub(super) parent_explicit_resolver: bool,
    pub(super) default_fingerprint: Option<crate::BrowserFingerprint>,
    pub(super) tun_platform: TunHostPlatform,
}

pub(super) struct Main<'a> {
    pub(super) endpoint: &'a OutboundServerEndpointPlan,
    pub(super) security: &'a StreamSecurityPlan,
    pub(super) xhttp: &'a XhttpPlan,
    pub(super) version: xhttp::VersionSelection,
    pub(super) security_input: Option<Value>,
    pub(super) transport_input: Map<String, Value>,
}

pub(super) fn capture(settings: &JsonObject) -> Map<String, Value> {
    ["path", "headers", "padding", "placement", "xmux", "maxHeaderBytes", "quic"]
        .into_iter()
        .filter_map(|key| {
            settings
                .get_exact(key)
                .map(|value| (key.to_owned(), value.clone()))
        })
        .collect()
}

#[allow(
    clippy::too_many_lines,
    reason = "XHTTP download leg parser reconciles inherited endpoint, security, QUIC, and XMUX settings"
)]
pub(super) fn parse(
    mut download: JsonObject,
    main: Main<'_>,
    dial: &mut Dial<'_>,
    certificates: &mut Certificates<'_>,
    general_limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeXhttpDownloadPlan, ConfigError> {
    let path = download.path().to_owned();
    let main_version = match (main.xhttp.native(), main.xhttp.mode()) {
        (_, XhttpMode::StreamOne) => {
            return Err(invalid(&path, "stream-one forbids an independent download"));
        }
        (
            Some(xhttp::NativeXhttpPlan::Outbound {
                version: XhttpHttpVersion::H1,
                ..
            }),
            XhttpMode::StreamUp | XhttpMode::PacketUp,
        ) => Some(XhttpHttpVersion::H1),
        (
            Some(xhttp::NativeXhttpPlan::Outbound {
                version: XhttpHttpVersion::H2,
                ..
            }),
            XhttpMode::StreamUp | XhttpMode::PacketUp,
        ) => Some(XhttpHttpVersion::H2),
        (
            Some(xhttp::NativeXhttpPlan::Outbound {
                version: XhttpHttpVersion::H3,
                ..
            }),
            XhttpMode::StreamUp | XhttpMode::PacketUp,
        ) => Some(XhttpHttpVersion::H3),
        (Some(xhttp::NativeXhttpPlan::Negotiated { .. }), XhttpMode::StreamUp | XhttpMode::PacketUp) => None,
        _ => {
            return Err(invalid(
                &path,
                "independent download is unsupported for this XHTTP mode and version",
            ));
        }
    };
    let version = optional_string(&mut download, "httpVersion")?.unwrap_or_else(|| {
        match (main.version.auto, main_version) {
            (true, _) | (_, None) => "auto",
            (_, Some(XhttpHttpVersion::H1)) => "h1",
            (_, Some(XhttpHttpVersion::H2)) => "h2",
            (_, Some(XhttpHttpVersion::H3)) => "h3",
        }
        .to_owned()
    });
    let declared = match version.as_str() {
        "h1" => Some(XhttpHttpVersion::H1),
        "h2" => Some(XhttpHttpVersion::H2),
        "h3" => Some(XhttpHttpVersion::H3),
        _ => None,
    };
    let endpoint_override = download.get_exact("server").is_some();
    let dl_hopping_peek = download
        .get_exact("quic")
        .and_then(|q| q.get("hopping"))
        .map(|h| {
            super::quic::peek_hopping_value(
                h,
                format!("{}.hopping", download.field_path("quic")),
            )
        })
        .transpose()?;
    let endpoint = endpoint::resolve(&main, &mut download, dl_hopping_peek.as_ref(), dial.tun_platform)?;
    let parent_defaults = (
        dial.parent.0,
        dial.parent.1,
        dial.parent_options.clone(),
    );
    let dial_field_path = download.field_path("dial");
    let (
        dial_has_explicit_detour,
        resolver,
        has_explicit_domain_resolver,
        sources,
        connect_timeout_secs,
        mut dial_options,
        dial_flags,
    ) = if let Some(settings) = super::take_object(&mut download, "dial")? {
        let explicit_detour = settings.get_exact("detour").is_some();
        let (mut res, src, timeout, opts, flags, explicit_res) = super::parse_outbound_dial(
            settings,
            dial.dns,
            &parent_defaults,
            dial.tun_platform,
            warnings,
        )?;
        if (explicit_detour || endpoint.is_unix()) && !explicit_res {
            res = None;
        }
        (explicit_detour, res, explicit_res, src, timeout, opts, flags)
    } else {
        (
            false,
            if endpoint.is_unix() {
                None
            } else {
                dial.parent.0
            },
            if endpoint.is_unix() {
                false
            } else {
                dial.parent_explicit_resolver
            },
            if endpoint.is_unix() {
                DirectDialSources::default()
            } else {
                dial.parent.1
            },
            None,
            dial.parent_options.clone(),
            OutboundDialExplicit::default(),
        )
    };
    dial_options.has_explicit_domain_resolver = has_explicit_domain_resolver;
    let shares_main_target = main.endpoint == &endpoint
        && (endpoint.is_unix()
            || (dial.parent_options.detour == dial_options.detour
                && (matches!(endpoint.network(), Some((AddressPlan::Ip(_), _)))
                    || (dial.parent.0 == resolver && endpoint.discovery().is_none()))));
    let role = Role::Client(&endpoint);
    let explicit_security = download.take_exact("security");
    let security_explicit = explicit_security.is_some();
    let explicit_name = explicit_security
        .as_ref()
        .and_then(|value| value.get("settings"))
        .is_some_and(|settings| settings.get("serverName").is_some());
    let security_input = explicit_security.or_else(|| {
        let mut inherited = main.security_input?;
        let change_alpn = if version == "auto" {
            main_version == Some(XhttpHttpVersion::H3)
        } else {
            declared != main_version
        };
        if change_alpn
            && let Some(settings) = inherited.get_mut("settings").and_then(Value::as_object_mut)
        {
            settings.remove("alpn");
        }
        Some(inherited)
    });
    let sec_settings = security_input
        .as_ref()
        .and_then(|sec| sec.get("settings"));
    if dl_hopping_peek.as_ref().is_some_and(|p| p.first_ip.is_some())
        && security_input
            .as_ref()
            .is_some_and(|sec| sec.get("type").and_then(Value::as_str) == Some("tls"))
        && sec_settings.and_then(|st| st.get("serverName")).is_none()
        && sec_settings
            .and_then(|st| st.get("verifyServerNames"))
            .is_none()
        && sec_settings
            .and_then(|st| st.get("insecure"))
            .and_then(Value::as_bool)
            != Some(true)
        && !super::security::json_trust_has_nameless_anchor(
            sec_settings.and_then(|st| st.get("trust")),
        )
    {
        return Err(invalid(
            download.field_path("security"),
            "hopping.ips with insecure: false requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
        ));
    }
    let mut version_field = JsonObject::from_value(
        Value::Object(Map::from_iter([(
            "httpVersion".to_owned(),
            Value::from(version),
        )])),
        path.clone(),
    )?;
    let version_selection =
        xhttp::take_version(&mut version_field, false, security_input.as_ref())?;
    let versions = version_selection.versions;
    let mut security_object = JsonObject::from_value(
        Value::Object(
            security_input
                .into_iter()
                .map(|value| ("security".to_owned(), value))
                .collect(),
        ),
        path.clone(),
    )?;
    let has_detour = dial_options.detour.is_some();
    let (security, handshake_timeout_secs) =
        security::parse_with_default_tcp_client_alpn_and_fingerprint(
            &mut security_object,
            role,
            security::StreamSecurityContext {
                network: StreamNetwork::Xhttp,
                xhttp_version: Some(version_selection),
                legacy_http_versions: None,
                default_tcp_client_alpn: false,
                default_fingerprint: dial.default_fingerprint,
                has_detour,
            },
            certificates,
            Some(dial.dns),
            warnings,
        )?;
    security_object.finish()?;
    if versions.includes(XhttpHttpVersion::H3) && endpoint.is_unix() {
        return Err(invalid(
            download.field_path("httpVersion"),
            "XHTTP/H3 download does not support server.unixPath",
        ));
    }
    let is_h3 = versions == XhttpVersions::Single(XhttpHttpVersion::H3);
    super::dial::finalize_dial_options_for_target(
        super::dial::DialTargetSpec {
            role: if is_h3 {
                super::dial::DialTargetRole::PureUdp
            } else {
                super::dial::DialTargetRole::Proxy {
                    supports_udp_socket: false,
                }
            },
            unix_server: endpoint.is_unix(),
            explicit_resolver: has_explicit_domain_resolver,
        },
        &security,
        &super::dial::DialFinalizeCtx {
            dial_path: &dial_field_path,
            tun_platform: dial.tun_platform,
            flags: dial_flags,
        },
        &mut dial_options,
        warnings,
    )?;
    if versions.includes(XhttpHttpVersion::H3) && !matches!(security, StreamSecurityPlan::Tls(_)) {
        return Err(invalid(
            download.field_path("security"),
            "XHTTP/H3 requires ordinary TLS",
        ));
    }
    if versions == XhttpVersions::Single(XhttpHttpVersion::H2)
        && (main_version != Some(XhttpHttpVersion::H2) || main.xhttp.mode() == XhttpMode::PacketUp)
        && !matches!(
            security,
            StreamSecurityPlan::None
                | StreamSecurityPlan::Tls(_)
                | StreamSecurityPlan::Reality(_)
        )
    {
        return Err(invalid(
            download.field_path("security"),
            "this H2 download path requires plaintext, ordinary TLS, or REALITY",
        ));
    }

    let headers_explicit = download.get_exact("headers").is_some();
    let explicit_quic = download.take_exact("quic");
    if explicit_quic.is_some() && !versions.includes(XhttpHttpVersion::H3) {
        return Err(invalid(
            download.field_path("quic"),
            "XHTTP download quic settings require httpVersion \"h3\"",
        ));
    }
    let mut settings = main.transport_input;
    if let Some(placement) = settings.get_mut("placement").and_then(Value::as_object_mut) {
        placement.remove("uplinkData");
    }
    if !versions.includes(XhttpHttpVersion::H3) {
        settings.remove("quic");
    } else if (endpoint_override || dial_has_explicit_detour)
        && let Some(quic) = settings.get_mut("quic").and_then(Value::as_object_mut)
    {
        quic.remove("hopping");
    }
    if let Some(xmux) = settings.get_mut("xmux").and_then(Value::as_object_mut) {
        if !versions.includes(XhttpHttpVersion::H1) {
            for field in ["maxEntries", "maxConnectionsPerEntry"] {
                xmux.remove(field);
            }
        }
        if !versions.includes(XhttpHttpVersion::H2) && !versions.includes(XhttpHttpVersion::H3) {
            for field in ["maxConnections", "maxStreamsPerConnection"] {
                xmux.remove(field);
            }
        }
    }
    for key in ["path", "headers", "padding", "placement", "maxHeaderBytes"] {
        if let Some(value) = download.take_exact(key) {
            settings.insert(key.to_owned(), value);
        }
    }
    if let Some(override_quic) = explicit_quic {
        let Value::Object(fields) = override_quic else {
            return Err(wrong_type(download.field_path("quic"), "object"));
        };
        let inherited = settings
            .entry("quic")
            .or_insert_with(|| Value::Object(Map::new()));
        let inherited = inherited
            .as_object_mut()
            .ok_or_else(|| wrong_type(download.field_path("quic"), "object"))?;
        inherited.extend(fields);
    }
    if let Some(override_value) = download.take_exact("xmux") {
        let Value::Object(fields) = override_value else {
            return Err(wrong_type(download.field_path("xmux"), "object"));
        };
        let inherited = settings
            .entry("xmux")
            .or_insert_with(|| Value::Object(Map::new()));
        let inherited = inherited
            .as_object_mut()
            .ok_or_else(|| wrong_type(download.field_path("xmux"), "object"))?;
        inherited.extend(fields);
    }
    let explicit_host = download.take_exact("host");
    let host = if endpoint_override || explicit_name {
        authority(role, &security, explicit_name)
    } else {
        Some(main.xhttp.host().to_owned())
    };
    if let Some(value) = explicit_host {
        settings.insert("host".into(), value);
    }
    let mode = if main.xhttp.mode() == XhttpMode::PacketUp {
        "packet-up"
    } else {
        "stream-up"
    };
    settings.insert("mode".into(), Value::from(mode));
    download.finish()?;
    let transport = xhttp::parse(
        JsonObject::from_value(Value::Object(settings), path.clone())?,
        &xhttp::XhttpParseContext {
            inbound: false,
            versions,
            reality: false,
            general_limits,
            general_quic,
            sources: Some(sources),
            authority: host.as_deref(),
            leg: xhttp::Leg::IndependentDownload,
        },
        warnings,
    )?;

    let same_verified_identity = match (main.security, &security) {
        (StreamSecurityPlan::Tls(main), StreamSecurityPlan::Tls(download)) => {
            match (main.raw_client(), download.raw_client()) {
                (Some(main), Some(download)) => {
                    !main.insecure()
                        && !download.insecure()
                        && main.disable_sni() == download.disable_sni()
                        && main.server_name() == download.server_name()
                        && main.verify_server_names() == download.verify_server_names()
                        && main.trust() == download.trust()
                        && main.root_certificates() == download.root_certificates()
                        && (!security_explicit
                            || (!main.trust_auto_reload() && !download.trust_auto_reload()))
                        && main.client_cert() == download.client_cert()
                        && same_ech_identity(main.ech(), download.ech())
                }
                _ => false,
            }
        }
        (
            StreamSecurityPlan::Reality(RealityPlan::Client(main)),
            StreamSecurityPlan::Reality(RealityPlan::Client(download)),
        ) => {
            main.server_name() == download.server_name()
                && main.public_key() == download.public_key()
                && main.mldsa65_verify() == download.mldsa65_verify()
        }
        _ => false,
    };
    let same_plain_endpoint = matches!(main.security, StreamSecurityPlan::None)
        && matches!(security, StreamSecurityPlan::None)
        && shares_main_target;
    let same_unverified_tls_endpoint = shares_main_target
        && match (main.security, &security) {
            (StreamSecurityPlan::Tls(main), StreamSecurityPlan::Tls(download)) => {
                match (main.raw_client(), download.raw_client()) {
                    (Some(main), Some(download)) => {
                        main.insecure()
                            && download.insecure()
                            && main.disable_sni() == download.disable_sni()
                            && main.server_name() == download.server_name()
                            && main.verify_server_names() == download.verify_server_names()
                            && main.client_cert() == download.client_cert()
                            && same_ech_identity(main.ech(), download.ech())
                    }
                    _ => false,
                }
            }
            _ => false,
        };
    let same_authority = canonical_authority(main.xhttp.host(), main.security)
        == canonical_authority(transport.host(), &security);
    let inherits_main_headers = !headers_explicit && !main.xhttp.headers().is_empty();
    let inherits_main_client_cert = !security_explicit
        && matches!(
            &security,
            StreamSecurityPlan::Tls(tls)
                if tls.raw_client().is_some_and(|c| c.client_cert().is_some())
        );
    let unverified_endpoint_changed = !security_explicit
        && !shares_main_target
        && matches!(
            main.security,
            StreamSecurityPlan::Tls(tls)
                if tls.raw_client().is_some_and(|c| {
                    c.insecure()
                        && (c.client_cert().is_some()
                            || !c.server_name().is_empty()
                            || c.verify_server_names().is_some())
                })
        );
    if inherits_main_headers
        && !(same_authority
            && (same_verified_identity || same_plain_endpoint || same_unverified_tls_endpoint))
    {
        return Err(invalid(
            format!("{path}.headers"),
            "download headers must be explicit across different peer or request identities",
        ));
    }
    if (inherits_main_client_cert
        && !(same_authority && (same_verified_identity || same_unverified_tls_endpoint)))
        || unverified_endpoint_changed
    {
        return Err(invalid(
            format!("{path}.security"),
            "download security must be explicit across different peer or request identities",
        ));
    }

    let main_hopping = main
        .xhttp
        .native_quic()
        .is_some_and(|quic| quic.hopping.is_some());
    let dl_hopping = transport
        .native_quic()
        .is_some_and(|quic| quic.hopping.is_some());
    let both_detour = dial.parent_options.detour.is_some() && dial_options.detour.is_some();
    if general_limits.max_outbound_connections == 1
        && !both_detour
        && !(dial.parent_options.detour.is_none()
            && dial_options.detour.is_none()
            && main_version == Some(XhttpHttpVersion::H3)
            && versions == XhttpVersions::Single(XhttpHttpVersion::H3)
            && !main_hopping
            && !dl_hopping
            && main.endpoint.network().zip(endpoint.network()).is_some_and(
                |((upload, _), (download, _))| {
                    can_share_udp_socket(
                        upload,
                        dial.parent.1,
                        &dial.parent_options,
                        download,
                        sources,
                        &dial_options,
                    )
                },
            ))
    {
        return Err(xhttp::single_socket_capacity_error());
    }

    Ok(NativeXhttpDownloadPlan {
        endpoint,
        resolver,
        has_explicit_domain_resolver,
        sources,
        dial_options,
        connect_timeout_secs,
        handshake_timeout_secs,
        shares_main_target,
        inherits_main_headers,
        inherits_main_client_cert,
        security,
        transport,
    })
}

fn same_ech_identity(
    main: Option<&crate::ClientEchPlan>,
    download: Option<&crate::ClientEchPlan>,
) -> bool {
    use crate::ClientEchSource;
    match (main, download) {
        (None, None) => true,
        (Some(a), Some(b)) => match (&a.source, &b.source) {
            (
                ClientEchSource::StaticInline { public_names: pa, .. },
                ClientEchSource::StaticInline { public_names: pb, .. },
            )
            | (
                ClientEchSource::StaticFile {
                    initial_public_names: pa,
                    auto_reload: false,
                    ..
                },
                ClientEchSource::StaticFile {
                    initial_public_names: pb,
                    auto_reload: false,
                    ..
                },
            ) => pa == pb && a.allow_no_record_fallback == b.allow_no_record_fallback,
            (
                ClientEchSource::StaticFile {
                    path: pa,
                    auto_reload: true,
                    ..
                },
                ClientEchSource::StaticFile {
                    path: pb,
                    auto_reload: true,
                    ..
                },
            ) => pa == pb,
            (
                ClientEchSource::DynamicDns {
                    query_server_name: qa,
                    domain_resolver: ra,
                    ..
                },
                ClientEchSource::DynamicDns {
                    query_server_name: qb,
                    domain_resolver: rb,
                    ..
                },
            ) => qa == qb && ra == rb && a.allow_no_record_fallback == b.allow_no_record_fallback,
            _ => false,
        },
        _ => false,
    }
}

fn can_share_udp_socket(
    main: &AddressPlan,
    main_sources: DirectDialSources,
    main_opts: &OutboundDialOptions,
    download: &AddressPlan,
    download_sources: DirectDialSources,
    download_opts: &OutboundDialOptions,
) -> bool {
    if main_opts.bind_interface != download_opts.bind_interface
        || main_opts.routing_mark != download_opts.routing_mark
        || main_opts.netns != download_opts.netns
        || main_opts.routing_table != download_opts.routing_table
    {
        return false;
    }
    let accepts_family = |address: &AddressPlan, family: IpAddr| match address {
        AddressPlan::Ip(ip) => ip.is_ipv4() == family.is_ipv4(),
        AddressPlan::Domain(_) => true,
    };
    [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()]
        .into_iter()
        .any(|family| {
            accepts_family(main, family)
                && accepts_family(download, family)
                && main_sources.for_address(family) == download_sources.for_address(family)
        })
}

fn canonical_authority<'a>(authority: &'a str, security: &StreamSecurityPlan) -> &'a str {
    let default_port = if matches!(security, StreamSecurityPlan::None) {
        ":80"
    } else {
        ":443"
    };
    authority.strip_suffix(default_port).unwrap_or(authority)
}
