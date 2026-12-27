// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};

use zeroize::Zeroizing;

use super::certificates::Certificates;
use super::security::{Role, warn_pq_vision_bypass};
use super::tun::TunHostPlatform;
use super::{
    invalid, missing, optional_bool, optional_string, required_string, take_array, take_object,
};
use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::vless::uuid_v5_nil;
use crate::{
    AddressPlan, ConfigError, ConfigWarning, NativeBrutalPlan, NativeInboundMultiplexPlan,
    NativeMultiplexProtocol, NativeOutboundMultiplexPlan, StreamNetwork, StreamPlan,
    StreamSecurityPlan, VisionPaddingPlan, VlessFlow, VlessInboundDecryptionPlan,
    VlessInboundPlan, VlessInboundUserPlan, VlessOutboundEncryptionPlan, VlessOutboundPlan,
    VlessUdpEncoding, VlessXudpMuxPlan,
};

#[allow(
    clippy::too_many_lines,
    reason = "native VLESS inbound parser validates transport, multiplex, users, decryption, Vision padding, fallbacks, and security in one pass"
)]
pub(super) fn inbound(
    object: &mut JsonObject,
    ctx: &mut super::inbounds::InboundProtocolCtx<'_, '_>,
) -> Result<(VlessInboundPlan, StreamPlan), ConfigError> {
    let super::inbounds::InboundProtocolCtx {
        certificates,
        policy_refs,
        limits,
        general_quic,
        startup_now_ms,
        tun_platform,
        default_udp_nat,
        warnings,
    } = ctx;
    let limits = *limits;
    let general_quic = *general_quic;
    let startup_now_ms = *startup_now_ms;
    let tun_platform = *tun_platform;
    let default_udp_nat = *default_udp_nat;
    let stream = super::transport::parse(
        object,
        Role::Server,
        certificates,
        limits,
        general_quic,
        None,
        warnings,
    )?;
    let (multiplex, mpx_enabled_path) = parse_inbound_multiplex(object, tun_platform, warnings)?;
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| super::empty_object(object.field_path("settings")));
    let default_flow_path = settings.field_path("flow");
    let default_flow = optional_flow(&mut settings)?;
    let default_vp = super::trojan::parse_vision_padding_override(&mut settings)?;
    let default_vision_padding = if let Some((ov, ref vp_path)) = default_vp {
        if default_flow != Some(VlessFlow::Vision) {
            return Err(invalid(
                vp_path,
                "settings.visionPadding requires settings.flow to be \"vision\"",
            ));
        }
        super::trojan::resolve_vision_padding(Some(ov), None, vp_path)?
    } else {
        VisionPaddingPlan::default()
    };
    let default_vp_override = default_vp.map(|(ov, _)| ov);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let udp_nat = super::tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "VLESS settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    let route_id_from_uuid = optional_bool(&mut settings, "routeIdFromUuid")?.unwrap_or(false);
    let decryption = super::encryption::inbound(&mut settings, warnings)?;
    let (fallbacks, fb_path) =
        super::anytls::parse_inbound_fallbacks_with_label(&mut settings, tun_platform, "VLESS")?;
    let users_path = settings.field_path("users");
    let values = take_array(&mut settings, "users")?;
    settings.finish()?;
    if !fallbacks.is_empty() {
        if !matches!(decryption, VlessInboundDecryptionPlan::None) {
            return Err(invalid(
                &fb_path,
                "vless fallbacks[] cannot be combined with settings.decryption",
            ));
        }
        if stream.network() != StreamNetwork::Tcp || stream.tcp_header().is_some() {
            return Err(invalid(
                &fb_path,
                "vless fallbacks[] is only supported with pure tcp transport",
            ));
        }
        super::anytls::warn_unmatched_fallback_alpn(&fallbacks, &fb_path, Some(&stream), warnings);
    }
    if values.is_empty() {
        warnings.push(ConfigWarning {
            path: users_path.clone(),
            message: "VLESS inbound has no accounts and will reject authentication".into(),
        });
    }
    let mut ids = HashMap::new();
    let mut route_id_keys = HashSet::new();
    let mut staged = Vec::with_capacity(values.len());
    for (index, value) in values.into_iter().enumerate() {
        let path = format!("{users_path}[{index}]");
        let mut user = JsonObject::from_value(value, path.clone())?;
        let uuid_path = user.field_path("uuid");
        let id = uuid(
            &Zeroizing::new(required_string(&mut user, "uuid")?),
            &uuid_path,
            warnings,
        )?;
        if ids.insert(id, index).is_some() {
            return Err(invalid(&uuid_path, "duplicate decoded UUID"));
        }
        if route_id_from_uuid {
            let mut key = id;
            key[6..8].fill(0);
            if !route_id_keys.insert(key) {
                return Err(invalid(&uuid_path, "duplicate 14-byte UUID authentication key with routeIdFromUuid enabled"));
            }
        }
        let name = optional_string(&mut user, "name")?.unwrap_or_default();
        let control = super::connection_policy::parse_account_control(
            &mut user,
            policy_refs,
            startup_now_ms,
            warnings,
        )?;
        let flow_path = user.field_path("flow");
        let explicit_flow = optional_flow(&mut user)?;
        let flow = explicit_flow.or(default_flow).unwrap_or_default();
        let flow_path = if explicit_flow.is_some() {
            flow_path
        } else {
            default_flow_path.clone()
        };
        let user_vp = super::trojan::parse_vision_padding_override(&mut user)?;
        let vision_padding = if flow == VlessFlow::Vision {
            let err_path = user_vp
                .as_ref()
                .map_or_else(|| user.field_path("visionPadding"), |(_, p)| p.clone());
            super::trojan::resolve_vision_padding(
                default_vp_override,
                user_vp.map(|(ov, _)| ov),
                &err_path,
            )?
        } else if let Some((_, vp_path)) = user_vp {
            return Err(invalid(
                &vp_path,
                "users[].visionPadding requires effective flow \"vision\"",
            ));
        } else {
            VisionPaddingPlan::default()
        };
        validate_flow(
            flow,
            &stream,
            !matches!(decryption, VlessInboundDecryptionPlan::None),
            &flow_path,
        )?;
        user.finish()?;
        staged.push((id, name, control, flow, flow_path, vision_padding, path));
    }
    let enabled_users: Vec<_> = staged.iter().filter(|item| item.2.enabled).collect();
    if multiplex.as_ref().is_some_and(|m| m.enabled)
        && !enabled_users.is_empty()
        && enabled_users
            .iter()
            .all(|item| item.3 == VlessFlow::Vision)
    {
        warnings.push(ConfigWarning {
            path: mpx_enabled_path,
            message: "enabling multiplex when all active accounts use flow \"vision\" has no benefit".into(),
        });
    }
    let users = staged
        .into_iter()
        .enumerate()
        .map(|(index, (id, name, control, flow, flow_path, vision_padding, path))| {
            if let Some(name_uuid) = (name.len() == 36).then(|| decode_uuid(&name)).flatten() {
                let name_path = format!("{path}.name");
                if ids.get(&name_uuid).is_some_and(|other| *other != index) {
                    return Err(invalid(
                        &name_path,
                        "VLESS display name matches another account's UUID",
                    ));
                }
                warnings.push(ConfigWarning {
                path: name_path,
                message: "a UUID-shaped VLESS name is only addressable as a credential identity".into(),
            });
            }
            Ok(VlessInboundUserPlan::native(
                id,
                name,
                flow,
                flow_path,
                control,
            )
            .with_vision_padding(vision_padding))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let inbound_encrypted = !matches!(decryption, VlessInboundDecryptionPlan::None);
    if let Some(df) = default_flow {
        validate_flow(df, &stream, inbound_encrypted, &default_flow_path)?;
    }
    if default_flow == Some(VlessFlow::Vision)
        || users.iter().any(|u| u.flow() == VlessFlow::Vision)
    {
        warn_pq_vision_bypass(
            stream.security(),
            object.field_path("security.settings.keyExchangeGroups"),
            warnings,
        );
    }
    let pure_tcp = stream.network() == StreamNetwork::Tcp && stream.tcp_header().is_none();
    let allows_vision = (pure_tcp
        && match stream.security() {
            StreamSecurityPlan::Reality(_) => true,
            StreamSecurityPlan::Tls(tls) => {
                tls.raw_versions() != Some(crate::TlsVersions::Tls12)
            }
            StreamSecurityPlan::None => false,
        })
        || inbound_encrypted;
    Ok((
        VlessInboundPlan::native(
            users,
            decryption,
            udp_relay,
            route_id_from_uuid,
            default_flow,
            allows_vision,
        )
        .with_default_vision_padding(default_vision_padding)
        .with_udp_nat(udp_nat)
        .with_multiplex(multiplex)
        .with_fallbacks(fallbacks),
        stream,
    ))
}

pub(super) fn decode_reverse_user_uuid(
    raw: &str,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<[u8; 16], ConfigError> {
    uuid(&Zeroizing::new(raw.to_owned()), path, warnings)
}

#[allow(
    clippy::too_many_lines,
    reason = "native VLESS outbound parser validates endpoint, hopping, encryption, Vision flow, transport, multiplex, and security in one pass"
)]
pub(super) fn outbound(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    limits: GeneralLimits,
    general_quic: super::NativeQuicGeneralPlan,
    dial: super::xhttp_download::Dial<'_>,
    is_reverse_bound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(VlessOutboundPlan, StreamPlan), ConfigError> {
    let hopping_peek = super::quic::peek_xhttp_hopping(object)?;
    let tun_platform = dial.tun_platform;
    let parsed_endpoint = super::server_plan::parse_outbound_server_endpoint(
        object,
        true,
        "",
        hopping_peek.as_ref(),
        tun_platform,
    )?;
    let address_path = parsed_endpoint.address_path;
    let endpoint = parsed_endpoint.endpoint;
    let has_detour = dial.parent_options.detour.is_some();
    let sec_settings = object
        .get_exact("security")
        .and_then(|sec| sec.get("settings"));
    if hopping_peek.as_ref().is_some_and(|p| p.first_ip.is_some())
        && object
            .get_exact("security")
            .is_some_and(|sec| sec.get("type").and_then(serde_json::Value::as_str) == Some("tls"))
        && sec_settings.and_then(|st| st.get("serverName")).is_none()
        && sec_settings
            .and_then(|st| st.get("verifyServerNames"))
            .is_none()
        && sec_settings
            .and_then(|st| st.get("insecure"))
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        && !super::security::json_trust_has_nameless_anchor(
            sec_settings.and_then(|st| st.get("trust")),
        )
    {
        return Err(invalid(
            format!("{}.settings.serverName", object.field_path("security")),
            "hopping.ips with insecure: false requires security.settings.serverName, verifyServerNames, or pinnedCertSha256Only",
        ));
    }
    let raw_tls_min_version = sec_settings
        .and_then(|st| st.get("minVersion"))
        .cloned();
    let raw_tls_max_version = sec_settings
        .and_then(|st| st.get("maxVersion"))
        .cloned();
    let tls_min_path = format!("{}.settings.minVersion", object.field_path("security"));
    let tls_max_path = format!("{}.settings.maxVersion", object.field_path("security"));
    let explicit_header_limit = object.get_exact("transport")
        .and_then(|transport| transport.get("settings"))
        .is_some_and(|settings| settings.get("maxHeaderBytes").is_some());
    let mut stream = super::transport::parse(
        object,
        Role::Client(&endpoint),
        certificates,
        limits,
        general_quic,
        Some(dial),
        warnings,
    )?;
    let multiplex = take_object(object, "multiplex")?;
    let mut settings =
        take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let uuid_path = settings.field_path("uuid");
    let mut id = uuid(
        &Zeroizing::new(required_string(&mut settings, "uuid")?),
        &uuid_path,
        warnings,
    )?;
    if let Some(route_id) = settings.take_exact("routeId") {
        let path = settings.field_path("routeId");
        let route_id = u16::try_from(super::integer(&path, &route_id)?)
            .map_err(|_| invalid(&path, "routeId must be in 0..=65535"))?;
        if is_reverse_bound {
            warnings.push(ConfigWarning {
                path,
                message: "routeId is ignored on vless outbounds bound by vlessReverse".into(),
            });
        } else {
            id[6..8].copy_from_slice(&route_id.to_be_bytes());
        }
    }
    let flow_path = settings.field_path("flow");
    let flow = optional_flow(&mut settings)?.unwrap_or_default();
    let vp_ov = super::trojan::parse_vision_padding_override(&mut settings)?;
    let vision_padding = if let Some((ov, vp_path)) = vp_ov {
        if flow != VlessFlow::Vision {
            return Err(invalid(
                &vp_path,
                "vless visionPadding requires flow \"vision\"",
            ));
        }
        super::trojan::resolve_vision_padding(Some(ov), None, &vp_path)?
    } else {
        VisionPaddingPlan::default()
    };
    let encryption = super::encryption::outbound(&mut settings, warnings)?;
    let encrypted = !matches!(encryption, VlessOutboundEncryptionPlan::None);
    if stream
        .http_upgrade()
        .is_some_and(|plan| plan.fast_open() || plan.early_data().is_some())
        && encrypted
    {
        return Err(invalid(
            format!("{}.settings", object.field_path("transport")),
            "HTTPUpgrade early data and fastOpen require encryption=none",
        ));
    }
    validate_flow(flow, &stream, encrypted, &flow_path)?;
    if flow == VlessFlow::Vision
        && !encrypted
        && let StreamSecurityPlan::Tls(tls) = stream.security_mut()
    {
        if let Some(min_val) = raw_tls_min_version.as_ref()
            && min_val.as_str() != Some("1.3")
        {
            return Err(invalid(
                &tls_min_path,
                "Vision without VLESS encryption requires TLS minVersion \"1.3\"",
            ));
        }
        if let Some(max_val) = raw_tls_max_version.as_ref()
            && max_val.as_str() != Some("1.3")
        {
            return Err(invalid(
                &tls_max_path,
                "Vision without VLESS encryption requires TLS maxVersion \"1.3\"",
            ));
        }
        tls.set_raw_versions(crate::TlsVersions::Tls13);
    }
    let unencrypted_non_empty_flow = flow != VlessFlow::None && !encrypted;
    if stream.xhttp().is_some_and(|xhttp| {
        xhttp.packet_pipeline_depth().is_some()
            && (unencrypted_non_empty_flow || (
                xhttp.native().and_then(|plan| plan.xmux_for(super::xhttp::XhttpHttpVersion::H2)).is_some()
                    && stream.xhttp_download().is_some_and(|download| {
                        matches!(download.transport.native(), Some(super::xhttp::NativeXhttpPlan::Outbound {
                            version: super::xhttp::XhttpHttpVersion::H2, ..
                        })) && !matches!(
                            download.security,
                            crate::StreamSecurityPlan::None
                                | crate::StreamSecurityPlan::Tls(_)
                                | crate::StreamSecurityPlan::Reality(_)
                        )
                    })
            ))
    })
    {
        return Err(invalid(
            format!("{}.settings.packetUp.pipelineDepth", object.field_path("transport")),
            "pipelineDepth requires a native packet-up data path",
        ));
    }
    if unencrypted_non_empty_flow
        && stream.xhttp().is_some_and(|xhttp| {
            xhttp.outbound_header_limits().is_some() &&
                (explicit_header_limit || matches!(xhttp.uplink().data_placement(),
                    crate::UplinkDataPlacement::Header | crate::UplinkDataPlacement::Cookie))
        })
    {
        let field = if explicit_header_limit { "maxHeaderBytes" } else { "placement.uplinkData.in" };
        return Err(invalid(
            format!("{}.settings.{field}", object.field_path("transport")),
            "XHTTP request shaping requires empty VLESS flow",
        ));
    }
    if unencrypted_non_empty_flow
        && stream.xhttp().is_some_and(|xhttp| {
            xhttp.mode() == crate::XhttpMode::PacketUp
                && matches!(xhttp.native(), Some(super::xhttp::NativeXhttpPlan::Negotiated { .. }))
        })
    {
        return Err(invalid(
            format!("{}.settings.httpVersion", object.field_path("transport")),
            "negotiated XHTTP packet-up requires empty VLESS flow",
        ));
    }
    let tcp_relay_path = settings.field_path("tcpRelay");
    let tcp_relay = match optional_bool(&mut settings, "tcpRelay")? {
        Some(false) if is_reverse_bound => {
            warnings.push(ConfigWarning {
                path: tcp_relay_path.clone(),
                message: "tcpRelay is ignored on vless outbounds bound by vlessReverse".into(),
            });
            true
        }
        Some(val) => val,
        None => true,
    };
    let udp_relay = match optional_bool(&mut settings, "udpRelay")? {
        Some(false) if is_reverse_bound => {
            warnings.push(ConfigWarning {
                path: settings.field_path("udpRelay"),
                message: "udpRelay is ignored on vless outbounds bound by vlessReverse".into(),
            });
            true
        }
        Some(val) => val,
        None => true,
    };
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &tcp_relay_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }
    let udp_encoding_path = settings.field_path("udpEncoding");
    let explicit_udp_encoding = optional_string(&mut settings, "udpEncoding")?;
    let parsed_udp_encoding = match explicit_udp_encoding.as_deref() {
        None => None,
        Some("xudp") => Some(VlessUdpEncoding::Xudp),
        Some("native") => Some(VlessUdpEncoding::Native),
        Some("packetAddr") => Some(VlessUdpEncoding::PacketAddr),
        Some(_) => {
            return Err(invalid(
                &udp_encoding_path,
                "unsupported VLESS udpEncoding",
            ));
        }
    };
    let xudp_mux_enabled_path = settings.field_path("xudpMux.enabled");
    let mut xudp_mux = parse_xudp_mux(&mut settings, is_reverse_bound, warnings)?;
    let udp_association_mode = super::tun::parse_udp_association_mode(
        &mut settings,
        udp_relay,
        None,
        is_reverse_bound,
        warnings,
    )?;
    if is_reverse_bound {
        if parsed_udp_encoding.is_some() {
            warnings.push(ConfigWarning {
                path: udp_encoding_path.clone(),
                message: "udpEncoding is ignored on vless outbounds bound by vlessReverse".into(),
            });
        }
    } else {
        if !udp_relay && explicit_udp_encoding.is_some() {
            return Err(invalid(
                &udp_encoding_path,
                "udpEncoding cannot be set when udpRelay is false",
            ));
        }
        let effective_udp_encoding = parsed_udp_encoding.unwrap_or(VlessUdpEncoding::Xudp);
        if xudp_mux.as_ref().is_some_and(|x| x.enabled)
            && (!udp_relay || effective_udp_encoding != VlessUdpEncoding::Xudp)
        {
            return Err(invalid(
                &xudp_mux_enabled_path,
                "xudpMux requires udpRelay: true and udpEncoding: \"xudp\"",
            ));
        }
        if flow == VlessFlow::Vision {
            match parsed_udp_encoding {
                Some(VlessUdpEncoding::PacketAddr) => {
                    return Err(invalid(
                        &udp_encoding_path,
                        "flow \"vision\" cannot be combined with udpEncoding \"packetAddr\"",
                    ));
                }
                Some(VlessUdpEncoding::Native) => {
                    warnings.push(ConfigWarning {
                        path: udp_encoding_path.clone(),
                        message: "flow \"vision\" with udpEncoding \"native\" sends an empty wire flow for UDP and may be rejected by strict peers; prefer \"xudp\"".into(),
                    });
                }
                None | Some(VlessUdpEncoding::Xudp) => {}
            }
        }
    }
    settings.finish()?;
    let explicit_non_default_udp_encoding = parsed_udp_encoding
        .is_some_and(|enc| enc != VlessUdpEncoding::Xudp);
    let multiplex = parse_outbound_multiplex(
        multiplex,
        &OutboundMultiplexContext {
            flow,
            is_reverse_bound,
            stream: &stream,
            explicit_udp_encoding: explicit_non_default_udp_encoding,
            udp_encoding_path: &udp_encoding_path,
            general_limits: limits,
            tun_platform,
        },
        &mut xudp_mux,
        warnings,
    )?;
    if flow == VlessFlow::Vision {
        warn_pq_vision_bypass(
            stream.security(),
            object.field_path("security.settings.keyExchangeGroups"),
            warnings,
        );
    }
    if !has_detour
        && let Some((address, _)) = endpoint.network()
        && matches!(stream.security(), StreamSecurityPlan::None)
        && !encrypted
        && needs_plaintext_warning(address)
        && let Some(addr_path) = address_path
    {
        warnings.push(ConfigWarning {
            path: addr_path,
            message: "high severity: VLESS has no encryption on its connection to this potentially public server".into(),
        });
    }
    Ok((
        VlessOutboundPlan::native(endpoint, id, flow, flow_path, encryption, udp_relay)
            .with_vision_padding(vision_padding)
            .with_tcp_relay(tcp_relay)
            .with_multiplex(multiplex)
            .with_udp_encoding(parsed_udp_encoding.unwrap_or_default())
            .with_xudp_mux(xudp_mux)
            .with_udp_association_mode(udp_association_mode),
        stream,
    ))
}

fn take_opt_u32(
    object: &mut JsonObject,
    key: &str,
    positive_only: bool,
) -> Result<Option<(u32, String)>, ConfigError> {
    let Some(val) = object.take_exact(key) else {
        return Ok(None);
    };
    let path = object.field_path(key);
    let raw = super::integer(&path, &val)?;
    let parsed = u32::try_from(raw)
        .map_err(|_| invalid(&path, "expected a non-negative 32-bit integer"))?;
    if positive_only && parsed == 0 {
        return Err(invalid(&path, "expected a positive integer"));
    }
    Ok(Some((parsed, path)))
}

const fn min_non_zero(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, v) | (v, 0) => v,
        (x, y) if x <= y => x,
        (_, y) => y,
    }
}

fn resolve_c205_watermarks(
    max_connections: Option<(u32, String)>,
    scale_up_streams: Option<(u32, String)>,
    max_streams_per_connection: Option<(u32, String)>,
    general_limits: GeneralLimits,
) -> Result<(u32, u32, u32), ConfigError> {
    let mc = max_connections.map_or(4, |(v, _)| v);
    let local_spc = max_streams_per_connection.map_or(0, |(v, _)| v);
    let eff_spc = min_non_zero(general_limits.max_streams_per_connection, local_spc);
    let su = match scale_up_streams {
        Some((v, path)) => {
            if (local_spc > 0 && v > local_spc) || (eff_spc > 0 && v > eff_spc) {
                return Err(invalid(
                    &path,
                    "scaleUpStreams cannot exceed maxStreamsPerConnection",
                ));
            }
            v
        }
        None => {
            if local_spc > 0 {
                if eff_spc > 0 {
                    local_spc.min(eff_spc)
                } else {
                    local_spc
                }
            } else if eff_spc > 0 {
                4.min(eff_spc)
            } else {
                4
            }
        }
    };
    Ok((mc, su, eff_spc))
}

fn parse_brutal(
    mut brutal: JsonObject,
    mpx_active: bool,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<NativeBrutalPlan>, bool), ConfigError> {
    let brutal_path = brutal.path().to_owned();
    let enabled_path = brutal.field_path("enabled");
    let enabled = optional_bool(&mut brutal, "enabled")?;
    let up_val = brutal.take_exact("upMbps");
    let up_path = brutal.field_path("upMbps");
    let up = up_val
        .map(|v| super::integer(&up_path, &v))
        .transpose()?;
    let down_val = brutal.take_exact("downMbps");
    let down_path = brutal.field_path("downMbps");
    let down = down_val
        .map(|v| super::integer(&down_path, &v))
        .transpose()?;
    brutal.finish()?;
    let has_any = enabled.is_some() || up.is_some() || down.is_some();
    if enabled == Some(true) {
        let up_mbps = up
            .filter(|&v| v > 0)
            .ok_or_else(|| invalid(&up_path, "brutal.upMbps must be a positive integer"))?;
        let down_mbps = down
            .filter(|&v| v > 0)
            .ok_or_else(|| invalid(&down_path, "brutal.downMbps must be a positive integer"))?;
        if tun_platform != TunHostPlatform::Linux {
            if mpx_active {
                warnings.push(ConfigWarning {
                    path: enabled_path,
                    message: "TCP Brutal is Linux-only and is ignored on this platform".into(),
                });
            }
            return Ok((None, has_any));
        }
        return Ok((
            Some(NativeBrutalPlan {
                enabled: true,
                up_mbps,
                down_mbps,
            }),
            has_any,
        ));
    }
    if mpx_active && (up.is_some() || down.is_some()) {
        warnings.push(ConfigWarning {
            path: brutal_path,
            message: "brutal.upMbps and downMbps are ignored when brutal.enabled is false".into(),
        });
    }
    Ok((None, has_any))
}

pub(super) fn parse_inbound_multiplex(
    object: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<NativeInboundMultiplexPlan>, String), ConfigError> {
    let default_path = object.field_path("multiplex.enabled");
    let Some(mut mpx) = take_object(object, "multiplex")? else {
        return Ok((None, default_path));
    };
    let mpx_path = mpx.path().to_owned();
    let enabled_path = mpx.field_path("enabled");
    let enabled = optional_bool(&mut mpx, "enabled")?.unwrap_or(false);
    let require_padding = optional_bool(&mut mpx, "requirePadding")?;
    let brutal_obj = take_object(&mut mpx, "brutal")?;
    mpx.finish()?;
    let (brutal, brutal_has_any) = match brutal_obj {
        Some(obj) => parse_brutal(obj, enabled, tun_platform, warnings)?,
        None => (None, false),
    };
    if !enabled {
        if require_padding.is_some() || brutal_has_any {
            warnings.push(ConfigWarning {
                path: mpx_path,
                message: "multiplex fields are ignored when multiplex.enabled is false".into(),
            });
        }
        return Ok((None, enabled_path));
    }
    Ok((
        Some(NativeInboundMultiplexPlan {
            enabled: true,
            require_padding: require_padding.unwrap_or(false),
            brutal,
        }),
        enabled_path,
    ))
}

pub(super) fn parse_xudp_mux(
    settings: &mut JsonObject,
    is_reverse_bound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<VlessXudpMuxPlan>, ConfigError> {
    const DEFAULT_MAX_SESSIONS_PER_CONNECTION: u32 = 16;
    let Some(mut xudp) = take_object(settings, "xudpMux")? else {
        return Ok(None);
    };
    let xudp_path = xudp.path().to_owned();
    let enabled_path = xudp.field_path("enabled");
    let enabled_opt = optional_bool(&mut xudp, "enabled")?;
    let enabled = enabled_opt.unwrap_or(false);
    let max_connections = take_opt_u32(&mut xudp, "maxConnections", false)?;
    let max_sessions = take_opt_u32(&mut xudp, "maxSessionsPerConnection", true)?;
    let idle = take_opt_u32(&mut xudp, "idleTimeoutSecs", false)?;
    let has_other = max_connections.is_some() || max_sessions.is_some() || idle.is_some();
    xudp.finish()?;
    if is_reverse_bound {
        if enabled {
            warnings.push(ConfigWarning {
                path: enabled_path,
                message: "xudpMux is ignored on vless outbounds bound by vlessReverse".into(),
            });
        }
        return Ok(None);
    }
    if !enabled {
        if has_other {
            warnings.push(ConfigWarning {
                path: xudp_path,
                message: "xudpMux fields are ignored when xudpMux.enabled is false".into(),
            });
        }
        return Ok(None);
    }
    Ok(Some(VlessXudpMuxPlan {
        enabled: true,
        max_connections: max_connections.map_or(0, |(v, _)| v),
        max_sessions_per_connection: max_sessions
            .map_or(DEFAULT_MAX_SESSIONS_PER_CONNECTION, |(v, _)| v),
        idle_timeout_secs: idle.map_or(NativeOutboundMultiplexPlan::DEFAULT_IDLE_TIMEOUT_SECS, |(v, _)| v),
    }))
}

pub(super) struct OutboundMultiplexContext<'a> {
    pub(super) flow: VlessFlow,
    pub(super) is_reverse_bound: bool,
    pub(super) stream: &'a StreamPlan,
    pub(super) explicit_udp_encoding: bool,
    pub(super) udp_encoding_path: &'a str,
    pub(super) general_limits: GeneralLimits,
    pub(super) tun_platform: TunHostPlatform,
}

#[allow(
    clippy::too_many_lines,
    reason = "outbound multiplex parser validates protocol-specific watermarks, Brutal congestion, Vision/reverse exclusions, and UDP warnings"
)]
pub(super) fn parse_outbound_multiplex(
    multiplex: Option<JsonObject>,
    ctx: &OutboundMultiplexContext<'_>,
    xudp_mux: &mut Option<VlessXudpMuxPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<NativeOutboundMultiplexPlan>, ConfigError> {
    let OutboundMultiplexContext {
        flow,
        is_reverse_bound,
        stream,
        explicit_udp_encoding,
        udp_encoding_path,
        general_limits,
        tun_platform,
    } = *ctx;
    let Some(mut mpx) = multiplex else {
        return Ok(None);
    };
    let mpx_path = mpx.path().to_owned();
    let enabled_path = mpx.field_path("enabled");
    let enabled = optional_bool(&mut mpx, "enabled")?.unwrap_or(false);
    let proto_path = mpx.field_path("protocol");
    let proto_str = optional_string(&mut mpx, "protocol")?;
    let max_connections = take_opt_u32(&mut mpx, "maxConnections", false)?;
    let scale_up = take_opt_u32(&mut mpx, "scaleUpStreams", true)?;
    let max_streams = take_opt_u32(&mut mpx, "maxStreamsPerConnection", false)?;
    let idle = take_opt_u32(&mut mpx, "idleTimeoutSecs", false)?;
    let padding_path = mpx.field_path("padding");
    let padding = optional_bool(&mut mpx, "padding")?;
    let only_tcp = optional_bool(&mut mpx, "onlyTcp")?;
    let brutal_path = mpx.field_path("brutal");
    let brutal_obj = take_object(&mut mpx, "brutal")?;
    mpx.finish()?;

    let protocol = match proto_str.as_deref() {
        None | Some("h2mux") => NativeMultiplexProtocol::H2Mux,
        Some("smux") => NativeMultiplexProtocol::SMux,
        Some("yamux") => NativeMultiplexProtocol::YaMux,
        Some("muxCool") => NativeMultiplexProtocol::MuxCool,
        Some(_) => return Err(invalid(proto_path, "unsupported multiplex protocol")),
    };

    if !enabled {
        let (_, brutal_has_any) = match brutal_obj {
            Some(obj) => parse_brutal(obj, false, tun_platform, warnings)?,
            None => (None, false),
        };
        if proto_str.is_some()
            || max_connections.is_some()
            || scale_up.is_some()
            || max_streams.is_some()
            || idle.is_some()
            || padding.is_some()
            || only_tcp.is_some()
            || brutal_has_any
        {
            warnings.push(ConfigWarning {
                path: mpx_path,
                message: "multiplex fields are ignored when multiplex.enabled is false".into(),
            });
        }
        return Ok(None);
    }

    if is_reverse_bound {
        return Err(invalid(
            enabled_path,
            "vless outbound bound by vlessReverse cannot enable multiplex",
        ));
    }
    if flow == VlessFlow::Vision {
        return Err(invalid(
            enabled_path,
            "flow \"vision\" cannot be combined with multiplex",
        ));
    }

    let (eff_mc, eff_su, eff_spc, eff_padding, eff_brutal) = match protocol {
        NativeMultiplexProtocol::MuxCool => {
            if padding == Some(true) {
                return Err(invalid(padding_path, "muxCool does not support padding"));
            }
            if brutal_obj.is_some() {
                return Err(invalid(brutal_path, "muxCool does not support brutal"));
            }
            if let Some((_, p)) = max_connections {
                return Err(invalid(p, "muxCool does not support maxConnections"));
            }
            if let Some((_, p)) = scale_up {
                return Err(invalid(p, "muxCool does not support scaleUpStreams"));
            }
            let (local_spc, max_spc_path) =
                max_streams.unwrap_or_else(|| (8, format!("{mpx_path}.maxStreamsPerConnection")));
            if !(1..=1024).contains(&local_spc) {
                return Err(invalid(
                    max_spc_path,
                    "muxCool maxStreamsPerConnection must be in 1..=1024",
                ));
            }
            let eff_spc = min_non_zero(general_limits.max_streams_per_connection, local_spc);
            (0, 0, eff_spc, false, None)
        }
        NativeMultiplexProtocol::H2Mux
        | NativeMultiplexProtocol::SMux
        | NativeMultiplexProtocol::YaMux => {
            let (mc, su, max_spc) =
                resolve_c205_watermarks(max_connections, scale_up, max_streams, general_limits)?;
            let (brutal, _) = match brutal_obj {
                Some(obj) => parse_brutal(obj, true, tun_platform, warnings)?,
                None => (None, false),
            };
            (mc, su, max_spc, padding.unwrap_or(false), brutal)
        }
    };

    if matches!(
        stream.network(),
        StreamNetwork::Grpc | StreamNetwork::Xhttp | StreamNetwork::Quic
    ) {
        warnings.push(ConfigWarning {
            path: mpx_path.clone(),
            message: "enabling multiplex over gRPC, XHTTP, or QUIC has no benefit because the transport already multiplexes".into(),
        });
    }

    let only_tcp_val = only_tcp.unwrap_or(false);
    if !only_tcp_val {
        if xudp_mux.as_ref().is_some_and(|x| x.enabled) {
            warnings.push(ConfigWarning {
                path: mpx_path.clone(),
                message: "xudpMux is ignored when multiplex handles UDP (onlyTcp is false)".into(),
            });
            *xudp_mux = None;
        }
        if explicit_udp_encoding {
            warnings.push(ConfigWarning {
                path: udp_encoding_path.to_owned(),
                message: "udpEncoding is ignored when multiplex handles UDP (onlyTcp is false)".into(),
            });
        }
    }

    Ok(Some(NativeOutboundMultiplexPlan {
        enabled: true,
        protocol,
        max_connections: eff_mc,
        scale_up_streams: eff_su,
        max_streams_per_connection: eff_spc,
        idle_timeout_secs: idle.map_or(NativeOutboundMultiplexPlan::DEFAULT_IDLE_TIMEOUT_SECS, |(v, _)| v),
        padding: eff_padding,
        only_tcp: only_tcp_val,
        brutal: eff_brutal,
    }))
}

pub(super) fn needs_plaintext_warning(address: &AddressPlan) -> bool {
    match address {
        AddressPlan::Ip(ip) => !weneed_routing_core::is_non_global(*ip),
        AddressPlan::Domain(_) => true,
    }
}

fn optional_flow(settings: &mut JsonObject) -> Result<Option<VlessFlow>, ConfigError> {
    optional_string(settings, "flow")?
        .map(|flow| match flow.as_str() {
            "" => Ok(VlessFlow::None),
            "vision" => Ok(VlessFlow::Vision),
            _ => Err(invalid(
                settings.field_path("flow"),
                "expected an empty flow or vision",
            )),
        })
        .transpose()
}

fn validate_flow(
    flow: VlessFlow,
    stream: &StreamPlan,
    encrypted: bool,
    path: &str,
) -> Result<(), ConfigError> {
    if flow == VlessFlow::None {
        return Ok(());
    }
    if !encrypted {
        if stream.network() != StreamNetwork::Tcp {
            return Err(invalid(
                path,
                "Vision without VLESS encryption requires pure tcp transport",
            ));
        }
        if stream.tcp_header().is_some() {
            return Err(invalid(
                path,
                "Vision without VLESS encryption cannot be combined with TCP HTTP header",
            ));
        }
        match stream.security() {
            StreamSecurityPlan::None => {
                return Err(invalid(
                    path,
                    "Vision requires VLESS encryption, TLS or REALITY",
                ));
            }
            StreamSecurityPlan::Tls(tls)
                if tls.raw_versions() == Some(crate::TlsVersions::Tls12) =>
            {
                return Err(invalid(
                    path,
                    "Vision without VLESS encryption requires TLS maxVersion \"1.3\"",
                ));
            }
            StreamSecurityPlan::Tls(_) | StreamSecurityPlan::Reality(_) => {}
        }
    }
    Ok(())
}

pub(super) fn uuid(
    text: &str,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<[u8; 16], ConfigError> {
    let (id, message) = if let Some(id) = decode_uuid(text) {
        let canonical = text.len() == 36 && !text.bytes().any(|byte| byte.is_ascii_uppercase());
        let v4 = id[6] >> 4 == 4 && id[8] >> 6 == 2;
        (
            id,
            (!canonical || !v4).then_some("VLESS UUID is not a canonical UUIDv4"),
        )
    } else {
        let bytes = text.as_bytes();
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Err(invalid(path, "VLESS UUID is blank"));
        }
        if bytes.len() > 30
            && (text.chars().any(char::is_whitespace)
                || bytes
                    .get(..bytes.len().saturating_sub(1))
                    .is_some_and(|prefix| prefix.contains(&b'-')))
        {
            return Err(invalid(
                path,
                "malformed UUID contains whitespace or a misplaced hyphen",
            ));
        }
        (
            uuid_v5_nil(bytes),
            Some("VLESS text identifier was mapped to UUIDv5"),
        )
    };
    if id == [0; 16] || id == [u8::MAX; 16] {
        return Err(invalid(path, "reserved VLESS UUID"));
    }
    if let Some(message) = message {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: message.into(),
        });
    }
    Ok(id)
}

pub(super) fn decode_uuid(text: &str) -> Option<[u8; 16]> {
    let text = text
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .or_else(|| text.strip_prefix("urn:uuid:"))
        .unwrap_or(text);
    let bytes = text.as_bytes();
    if !matches!(bytes.len(), 32 | 36) {
        return None;
    }
    let mut hex = [0u8; 32];
    let mut offset = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        if bytes.len() == 36 && matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
        } else {
            let slot = hex.get_mut(offset)?;
            *slot = u8::try_from(char::from(byte).to_digit(16)?).ok()?;
            offset += 1;
        }
    }
    let mut out = [0u8; 16];
    for (dst, &[hi, lo]) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Dynamic VLESS user validation parameters matching native startup validation.
pub struct VlessLiveUserInput<'a> {
    pub raw_uuid: &'a str,
    pub name: &'a str,
    pub flow: Option<&'a str>,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated dynamic VLESS account ready for insertion into live `VlessInboundRuntime`.
pub struct VlessLiveUserValidated {
    pub id: [u8; 16],
    pub account_id: Box<str>,
    pub canonical_uuid: Zeroizing<Box<str>>,
    pub flow: VlessFlow,
    pub control: super::connection_policy::NativeAccountControl,
    pub warnings: Vec<String>,
}

/// Validates one dynamically added VLESS user against startup uniqueness, flow, and policy rules.
///
/// # Errors
/// Returns a concise validation error if UUID decoding, 16/14-byte uniqueness, `flow`,
/// UUID-vs-name namespace isolation, time window, or `policy` fails.
pub fn validate_vless_live_user(
    input: &VlessLiveUserInput<'_>,
    existing_ids: &[[u8; 16]],
    route_id_from_uuid: bool,
    allows_vision: bool,
    default_flow: Option<VlessFlow>,
    connection_policy: &super::connection_policy::NativeConnectionPolicyPlan,
) -> Result<VlessLiveUserValidated, String> {
    let mut cfg_warnings = Vec::new();
    let id = uuid(input.raw_uuid, "$.uuid", &mut cfg_warnings).map_err(|e| e.to_string())?;
    if existing_ids.contains(&id) {
        return Err("duplicate decoded UUID".to_owned());
    }
    if route_id_from_uuid {
        let mut new_key = id;
        new_key[6..8].fill(0);
        for existing in existing_ids {
            let mut key = *existing;
            key[6..8].fill(0);
            if key == new_key {
                return Err(
                    "duplicate 14-byte UUID authentication key with routeIdFromUuid enabled"
                        .to_owned(),
                );
            }
        }
    }
    let flow = match input.flow {
        None => default_flow.unwrap_or_default(),
        Some("") => VlessFlow::None,
        Some("vision") => VlessFlow::Vision,
        Some(_) => return Err("expected an empty flow or vision".to_owned()),
    };
    if flow != VlessFlow::None && !allows_vision {
        return Err("Vision requires VLESS encryption, TLS or REALITY".to_owned());
    }
    let mut warnings: Vec<String> = cfg_warnings
        .into_iter()
        .map(|w| w.message.into_owned())
        .collect();
    validate_vless_live_name_only(input.name, Some(id), existing_ids, &mut warnings)?;
    if let Some(policy_name) = input.policy
        && (policy_name.is_empty() || connection_policy.profile(policy_name).is_none())
    {
        return Err(format!("unknown connectionPolicy profile '{policy_name}'"));
    }
    if let (Some(nb), Some(exp)) = (input.not_before_unix_ms, input.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    Ok(VlessLiveUserValidated {
        id,
        account_id: super::connection_policy::vless_account_id(&id),
        canonical_uuid: Zeroizing::new(crate::vless::format_canonical_vless_uuid(&id).into_boxed_str()),
        flow,
        control: super::connection_policy::NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
        warnings,
    })
}

/// Validates mutable fields on `PATCH /api/v1/inbounds/{tag}/users/{id}` for VLESS.
///
/// # Errors
/// Returns a concise error if `name`, `flow`, `policy`, or `notBefore`/`expiresAt` violates schema rules.
pub fn validate_vless_live_user_name_and_flow(
    name: &str,
    self_id: [u8; 16],
    existing_ids: &[[u8; 16]],
    flow_str: Option<&str>,
    allows_vision: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<VlessFlow>, String> {
    validate_vless_live_name_only(name, Some(self_id), existing_ids, warnings)?;
    match flow_str {
        None => Ok(None),
        Some("") => Ok(Some(VlessFlow::None)),
        Some("vision") => {
            if !allows_vision {
                return Err("Vision requires VLESS encryption, TLS or REALITY".to_owned());
            }
            Ok(Some(VlessFlow::Vision))
        }
        Some(_) => Err("expected an empty flow or vision".to_owned()),
    }
}

fn validate_vless_live_name_only(
    name: &str,
    self_id: Option<[u8; 16]>,
    existing_ids: &[[u8; 16]],
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    validate_uuid_display_name(name, self_id, existing_ids, "VLESS", warnings)
}

pub(super) fn validate_uuid_display_name(
    name: &str,
    self_id: Option<[u8; 16]>,
    existing_ids: &[[u8; 16]],
    protocol_label: &str,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if name.len() == 36
        && let Some(name_uuid) = decode_uuid(name)
    {
        let matches_other = existing_ids
            .iter()
            .any(|other| *other == name_uuid && Some(*other) != self_id);
        if matches_other {
            return Err(format!(
                "{protocol_label} display name matches another account's UUID"
            ));
        }
        warnings.push(format!(
            "a UUID-shaped {protocol_label} name is only addressable as a credential identity"
        ));
    }
    Ok(())
}
