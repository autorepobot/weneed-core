// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::{NonZeroU32, NonZeroU64};

use serde_json::Value;

use super::transport::{NativeHttpFields, http_fields};
use super::{integer, invalid, optional_bool, optional_string, required, take_object};
use crate::config::GeneralLimits;
use crate::json::JsonObject;
use crate::xhttp::RawXhttp;
use crate::{ConfigError, ConfigWarning, Int32Range, XhttpPlan};

/// A native integer range with inclusive bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeXmuxRange {
    min: u32,
    max: u32,
}

impl NativeXmuxRange {
    const fn fixed(value: u32) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub(super) const fn bounded(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    #[must_use]
    pub const fn bounds(self) -> (u32, u32) {
        (self.min, self.max)
    }
}

/// Native XMUX capacity units selected for the actual HTTP version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeXmuxCapacity {
    /// One entry can own multiple HTTP/1.x TCP connections.
    H1 {
        max_entries: NativeXmuxRange,
        max_connections_per_entry: u32,
    },
    /// Counts each actual H2 or QUIC connection, independently of OS sockets.
    Multiplexed {
        max_connections: NativeXmuxRange,
        max_streams_per_connection: u32,
    },
}

/// The selected native XHTTP carrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpHttpVersion {
    H1,
    H2,
    H3,
}

/// Native HTTP versions assigned to one XHTTP listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpVersions {
    Single(XhttpHttpVersion),
    H1AndH2,
    H1AndH3,
    H2AndH3,
    H1H2AndH3,
}

impl XhttpVersions {
    #[must_use]
    pub fn includes(self, version: XhttpHttpVersion) -> bool {
        match self {
            Self::Single(selected) => selected == version,
            Self::H1AndH2 => matches!(version, XhttpHttpVersion::H1 | XhttpHttpVersion::H2),
            Self::H1AndH3 => matches!(version, XhttpHttpVersion::H1 | XhttpHttpVersion::H3),
            Self::H2AndH3 => matches!(version, XhttpHttpVersion::H2 | XhttpHttpVersion::H3),
            Self::H1H2AndH3 => true,
        }
    }

    #[must_use]
    pub const fn tcp_versions(self) -> Option<Self> {
        match self {
            Self::Single(XhttpHttpVersion::H3) => None,
            Self::H1AndH3 => Some(Self::Single(XhttpHttpVersion::H1)),
            Self::H2AndH3 => Some(Self::Single(XhttpHttpVersion::H2)),
            Self::H1H2AndH3 => Some(Self::H1AndH2),
            other => Some(other),
        }
    }
}

/// Validated native XMUX controls. Zero disables the individual limit or trigger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeXmuxPlan {
    pub capacity: NativeXmuxCapacity,
    /// A split multiplexed session needs two connections in this one pool.
    pub split_across_connections: bool,
    pub scale_up_streams: NativeXmuxRange,
    pub max_reuse_times: NativeXmuxRange,
    pub max_requests: NativeXmuxRange,
    pub max_reusable_secs: NativeXmuxRange,
    /// Only HTTP/3 uses on-demand keepalive when this is absent.
    pub configured_keep_alive_secs: Option<u32>,
}

/// Native XHTTP inbound pending-session and buffering budgets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeXhttpInboundLimits {
    pub max_pending_sessions: NonZeroU32,
    pub pending_timeout_secs: NonZeroU32,
    pub max_buffered_bytes: NonZeroU64,
    pub max_sessions: Option<NonZeroU32>,
    pub max_session_buffered_bytes: Option<NonZeroU64>,
}

/// Native XHTTP role-specific runtime settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeXhttpPlan {
    Inbound {
        versions: XhttpVersions,
        max_requests_per_connection: NonZeroU32,
        headers: NativeXhttpHeaderLimits,
        inbound_limits: NativeXhttpInboundLimits,
        stream_up_keep_alive_secs: NativeXmuxRange,
    },
    Outbound {
        version: XhttpHttpVersion,
        xmux: NativeXmuxPlan,
    },
    Negotiated {
        h1: Option<NativeXmuxPlan>,
        h2: Option<NativeXmuxPlan>,
    },
}

impl NativeXhttpPlan {
    #[must_use]
    pub fn xmux_for(self, version: XhttpHttpVersion) -> Option<NativeXmuxPlan> {
        match (self, version) {
            (
                Self::Outbound {
                    version: selected,
                    xmux,
                },
                version,
            ) if selected == version => Some(xmux),
            (Self::Negotiated { h1, .. }, XhttpHttpVersion::H1) => h1,
            (Self::Negotiated { h2, .. }, XhttpHttpVersion::H2) => h2,
            _ => None,
        }
    }
}

/// Separate application and protocol request-head limits on a native listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeXhttpHeaderLimits {
    pub application: u32,
    pub protocol: u32,
}

#[derive(Clone, Copy)]
pub(super) struct VersionSelection {
    pub(super) versions: XhttpVersions,
    pub(super) auto: bool,
}

impl From<XhttpVersions> for VersionSelection {
    fn from(versions: XhttpVersions) -> Self {
        Self {
            versions,
            auto: false,
        }
    }
}

pub(super) fn take_version(
    settings: &mut JsonObject,
    inbound: bool,
    security: Option<&Value>,
) -> Result<VersionSelection, ConfigError> {
    if inbound {
        return take_listener_versions(settings).map(VersionSelection::from);
    }
    let field = "httpVersion";
    let value = settings.take_exact(field);
    let version = if let Some(value) = &value {
        value.as_str()
    } else {
        Some("auto")
    };
    let auto = version == Some("auto");
    match version {
        Some("auto") => match security
            .and_then(|value| value.get("type"))
            .and_then(Value::as_str)
        {
            None | Some("none") => Ok(XhttpHttpVersion::H1),
            Some("reality") => Ok(XhttpHttpVersion::H2),
            Some("tls") => {
                let offers_h2 = security
                    .and_then(|value| value.get("settings"))
                    .and_then(|settings| settings.get("alpn"))
                    .is_none_or(|alpn| {
                        alpn.as_array().is_some_and(|protocols| {
                            protocols
                                .iter()
                                .any(|protocol| protocol.as_str() == Some("h2"))
                        })
                    });
                let versions = if offers_h2 {
                    XhttpVersions::H1AndH2
                } else {
                    XhttpVersions::Single(XhttpHttpVersion::H1)
                };
                return Ok(VersionSelection {
                    versions,
                    auto: true,
                });
            }
            _ => Err(invalid(
                settings.field_path(field),
                "XHTTP auto requires none, TLS or REALITY",
            )),
        },
        Some("h1") => Ok(XhttpHttpVersion::H1),
        Some("h2") => Ok(XhttpHttpVersion::H2),
        Some("h3") if cfg!(feature = "experimental-h3") => Ok(XhttpHttpVersion::H3),
        _ => Err(invalid(
            settings.field_path(field),
            "expected one explicit supported XHTTP version",
        )),
    }
    .map(|version| VersionSelection {
        versions: XhttpVersions::Single(version),
        auto,
    })
}

fn take_listener_versions(settings: &mut JsonObject) -> Result<XhttpVersions, ConfigError> {
    use XhttpHttpVersion::{H1, H2, H3};
    let Some(value) = settings.take_exact("httpVersions") else {
        return Ok(XhttpVersions::H1AndH2);
    };
    let path = settings.field_path("httpVersions");
    let versions = super::rules::nonempty_array(value, &path)?;
    let mut enabled = [false; 3];
    for (index, version) in versions.iter().enumerate() {
        let field = format!("{path}[{index}]");
        let slot = match version.as_str() {
            Some("h1") => 0,
            Some("h2") => 1,
            Some("h3") if cfg!(feature = "experimental-h3") => 2,
            _ => {
                return Err(invalid(
                    &field,
                    "expected an HTTP version supported by this build",
                ));
            }
        };
        if let Some(entry) = enabled.get_mut(slot)
            && std::mem::replace(entry, true)
        {
            return Err(invalid(&field, "duplicate XHTTP HTTP version"));
        }
    }
    match enabled {
        [true, false, false] => Ok(XhttpVersions::Single(H1)),
        [false, true, false] => Ok(XhttpVersions::Single(H2)),
        [false, false, true] => Ok(XhttpVersions::Single(H3)),
        [true, true, false] => Ok(XhttpVersions::H1AndH2),
        [true, false, true] => Ok(XhttpVersions::H1AndH3),
        [false, true, true] => Ok(XhttpVersions::H2AndH3),
        [true, true, true] => Ok(XhttpVersions::H1H2AndH3),
        [false, false, false] => unreachable!("checked nonempty versions"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Leg {
    SameEndpoint,
    IndependentUpload,
    IndependentDownload,
}

pub(super) struct XhttpParseContext<'a> {
    pub(super) inbound: bool,
    pub(super) versions: XhttpVersions,
    pub(super) reality: bool,
    pub(super) general_limits: GeneralLimits,
    pub(super) general_quic: super::NativeQuicGeneralPlan,
    pub(super) sources: Option<crate::handler::DirectDialSources>,
    pub(super) authority: Option<&'a str>,
    pub(super) leg: Leg,
}

#[allow(
    clippy::too_many_lines,
    reason = "XHTTP transport parser validates mode, headers, padding, placement, QUIC, and XMUX settings across inbound and outbound legs"
)]
pub(super) fn parse(
    mut settings: JsonObject,
    ctx: &XhttpParseContext<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<XhttpPlan, ConfigError> {
    let XhttpParseContext {
        inbound,
        versions,
        reality,
        general_limits,
        general_quic,
        sources,
        authority,
        leg,
    } = *ctx;
    let settings_path = settings.path().to_owned();
    let mode = match optional_string(&mut settings, "mode")?.as_deref() {
        None | Some("auto") if inbound => "auto",
        None | Some("auto") if reality && leg == Leg::IndependentUpload => "stream-up",
        None | Some("auto") if reality => "stream-one",
        None | Some("auto" | "packet-up") => "packet-up",
        Some("stream-one") => "stream-one",
        Some("stream-up") => "stream-up",
        _ => {
            return Err(invalid(
                settings.field_path("mode"),
                "expected auto, stream-one, stream-up or packet-up",
            ));
        }
    };
    let NativeHttpFields {
        host,
        path,
        headers,
        inbound_hosts,
        outbound_headers,
    } = http_fields(&mut settings, inbound, authority)?;
    let mut fields = RawXhttp::empty(settings_path.clone());
    fields.host = host;
    fields.path = path;
    fields.headers = headers;
    mode.clone_into(&mut fields.mode);
    if let Some(padding) = take_object(&mut settings, "padding")? {
        parse_padding(padding, &mut fields, warnings)?;
    }
    if inbound {
        if settings.get_exact("noGrpcHeader").is_some() {
            return Err(invalid(
                settings.field_path("noGrpcHeader"),
                "noGrpcHeader is outbound-only in XHTTP",
            ));
        }
        if let Some(value) = optional_bool(&mut settings, "noSseHeader")? {
            fields.no_sse_header = value;
        }
    } else {
        if settings.get_exact("noSseHeader").is_some() {
            return Err(invalid(
                settings.field_path("noSseHeader"),
                "noSseHeader is inbound-only in XHTTP",
            ));
        }
        if let Some(value) = optional_bool(&mut settings, "noGrpcHeader")? {
            fields.no_grpc_header = value;
        }
    }
    let outbound_header_limits = if inbound {
        None
    } else {
        Some(header_limits(&mut settings)?)
    };
    let stream_up_keep_alive_secs = if inbound {
        let su = if let Some(value) = settings.take_exact("streamUpKeepAliveSecs") {
            let path = settings.field_path("streamUpKeepAliveSecs");
            let (min, max) = if value.is_number() {
                let val = integer32(&value, &path)?;
                (val, val)
            } else {
                interval_or_scalar(value, &path, 1)?
            };
            if i32::try_from(max).is_err() {
                return Err(invalid(&path, "streamUpKeepAliveSecs exceeds runtime i32 limit"));
            }
            NativeXmuxRange::bounded(min, max)
        } else {
            NativeXmuxRange::bounded(20, 80)
        };
        fields.sc_stream_up_server_secs = Int32Range::from_native_bounds(
            su.min,
            su.max,
            &settings.field_path("streamUpKeepAliveSecs"),
        )?;
        Some(su)
    } else {
        None
    };
    let payload_placement = super::xhttp_placement::parse(
        &mut settings,
        &mut fields,
        &outbound_headers,
        mode,
        inbound,
        outbound_header_limits.is_some() && leg != Leg::IndependentDownload,
        warnings,
    )?;
    let (outbound_method, allowed_methods) = if inbound {
        (None, parse_allowed_uplink_methods(&mut settings, mode)?)
    } else {
        (parse_uplink_method(&mut settings, mode, payload_placement, warnings)?, Vec::new())
    };
    let (request_headers, response_headers) = if inbound {
        (
            super::xhttp_headers::parse_request_headers(&mut settings, &fields, mode)?,
            super::xhttp_headers::parse_response_headers(&mut settings, &fields)?,
        )
    } else {
        (crate::XhttpRequestHeaders::default(), crate::XhttpResponseHeaders::default())
    };
    let quic_path = settings.field_path("quic");
    let quic_obj = take_object(&mut settings, "quic")?;
    let allows_quic = (inbound && versions.includes(XhttpHttpVersion::H3))
        || (!inbound && versions == XhttpVersions::Single(XhttpHttpVersion::H3));
    let native_quic = if let Some(obj) = quic_obj {
        if !allows_quic {
            return Err(invalid(
                quic_path,
                "XHTTP quic settings require HTTP/3",
            ));
        }
        Some(super::quic::parse_xhttp_quic(
            obj,
            inbound,
            general_quic,
            general_limits.quic,
            sources,
        )?)
    } else if allows_quic {
        Some(super::quic::NativeXhttpQuicPlan {
            gso: general_quic.gso,
            ..Default::default()
        })
    } else {
        None
    };
    let mut packet_pipeline_depth = None;
    let native = if inbound {
        let limits = take_object(&mut settings, "limits")?
            .unwrap_or_else(|| super::empty_object(settings.field_path("limits")));
        inbound_limits(
            limits,
            &mut fields,
            versions,
            mode,
            stream_up_keep_alive_secs.ok_or_else(|| {
                invalid(&settings_path, "inbound streamUpKeepAliveSecs missing")
            })?,
            general_limits.max_streams_per_connection,
        )?
    } else {
        let mut interval = (30, 30);
        if let Some(mut packet_up) = take_object(&mut settings, "packetUp")? {
            if mode != "packet-up" {
                return Err(invalid(
                    packet_up.path(),
                    "packetUp requires packet-up mode",
                ));
            }
            if let Some(value) = packet_up.take_exact("maxEachPostBytes") {
                let path = packet_up.field_path("maxEachPostBytes");
                let (min, max) = interval_or_scalar(value, &path, 1)?;
                validate_post_bytes(min, max, &path)?;
                fields.sc_max_each_post_bytes =
                    Int32Range::from_native_bounds(min, max, &path)?;
            }
            if let Some(value) = packet_up.take_exact("minPostsIntervalMs") {
                let path = packet_up.field_path("minPostsIntervalMs");
                interval = interval_or_scalar(value, &path, 0)?;
                if i32::try_from(interval.1).is_err() {
                    return Err(invalid(
                        &path,
                        "packet interval exceeds the runtime integer limit",
                    ));
                }
            }
            if let Some(value) = packet_up.take_exact("pipelineDepth") {
                let path = packet_up.field_path("pipelineDepth");
                let depth = u32::try_from(integer(&path, &value)?)
                    .ok()
                    .and_then(NonZeroU32::new)
                    .ok_or_else(|| invalid(&path, "pipelineDepth must be a positive 32-bit integer"))?;
                if leg == Leg::IndependentDownload {
                    return Err(invalid(path, "pipelineDepth belongs to the packet-up upload leg"));
                }
                packet_pipeline_depth = Some(depth);
            }
            packet_up.finish()?;
        }
        if mode == "packet-up" && leg != Leg::IndependentDownload {
            let (min, max) = interval;
            fields.sc_min_posts_interval_ms = Int32Range::from_native_bounds(
                min,
                max,
                &settings.field_path("packetUp.minPostsIntervalMs"),
            )?;
        }
        let xmux = take_object(&mut settings, "xmux")?
            .unwrap_or_else(|| super::empty_object(settings.field_path("xmux")));
        let minimum_requests = if leg != Leg::SameEndpoint || mode == "stream-one" {
            1
        } else {
            2
        };
        match versions {
            XhttpVersions::Single(version) => NativeXhttpPlan::Outbound {
                version,
                xmux: parse_xmux(xmux, version, minimum_requests, general_limits, warnings)?
                    .required()?,
            },
            XhttpVersions::H1AndH2 => {
                let mut h1 = xmux.clone();
                let mut h2 = xmux;
                for field in ["maxConnections", "maxStreamsPerConnection"] {
                    h1.take_exact(field);
                }
                for field in ["maxEntries", "maxConnectionsPerEntry"] {
                    h2.take_exact(field);
                }
                let mut h1 = parse_xmux(
                    h1,
                    XhttpHttpVersion::H1,
                    minimum_requests,
                    general_limits,
                    warnings,
                )?;
                let h2 = parse_xmux(
                    h2,
                    XhttpHttpVersion::H2,
                    minimum_requests,
                    general_limits,
                    warnings,
                )?;
                if h2.infeasible.is_some()
                    && let Some(error) = h1.infeasible.take()
                {
                    return Err(error);
                }
                NativeXhttpPlan::Negotiated {
                    h1: h1.candidate(
                        "negotiated H1 cannot fit the initial XHTTP requests",
                        warnings,
                    ),
                    h2: h2.candidate(
                        "negotiated H2 cannot fit the initial XHTTP requests",
                        warnings,
                    ),
                }
            }
            _ => {
                return Err(invalid(
                    settings.field_path("httpVersion"),
                    "invalid outbound XHTTP versions",
                ));
            }
        }
    };
    settings.finish()?;
    crate::xhttp::validate_native_xhttp(fields)
        .map(|plan| {
            plan.with_native(native)
                .with_native_hosts(inbound_hosts)
                .with_native_outbound_headers(outbound_headers)
                .with_native_headers(request_headers, response_headers)
                .with_native_methods(outbound_method, allowed_methods)
                .with_outbound_header_limits(outbound_header_limits)
                .with_packet_pipeline_depth(packet_pipeline_depth)
                .with_native_quic(native_quic)
        })
}

fn parse_allowed_uplink_methods(
    settings: &mut JsonObject,
    mode: &str,
) -> Result<Vec<String>, ConfigError> {
    let Some(value) = settings.take_exact("allowedUplinkMethods") else {
        return Ok(Vec::new());
    };
    let path = settings.field_path("allowedUplinkMethods");
    let Value::Array(values) = value else {
        return Err(invalid(path, "expected a nonempty HTTP method array"));
    };
    if values.is_empty() {
        return Err(invalid(path, "expected a nonempty HTTP method array"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut allowed = Vec::new();
    for (index, value) in values.into_iter().enumerate() {
        let path = format!("{path}[{index}]");
        let Value::String(value) = value else {
            return Err(invalid(path, "expected an HTTP method string"));
        };
        let method = normalize_uplink_method(value, &path)?;
        if matches!(method.as_str(), "CONNECT" | "TRACE")
            || matches!(mode, "stream-one" | "stream-up")
                && matches!(method.as_str(), "GET" | "HEAD")
        {
            return Err(invalid(path, "HTTP method is incompatible with this uplink mode"));
        }
        if !seen.insert(method.clone()) {
            return Err(invalid(path, "duplicate XHTTP uplink method"));
        }
        allowed.push(method);
    }
    Ok(allowed)
}

fn parse_uplink_method(
    settings: &mut JsonObject,
    mode: &str,
    payload_placement: Option<crate::UplinkDataPlacement>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<String>, ConfigError> {
    let Some(method) = optional_string(settings, "uplinkHttpMethod")? else {
        return Ok(None);
    };
    let path = settings.field_path("uplinkHttpMethod");
    let method = normalize_uplink_method(method, &path)?;
    if matches!(method.as_str(), "CONNECT" | "TRACE" | "OPTIONS") {
        return Err(invalid(path, "HTTP method is reserved and cannot carry XHTTP uplink"));
    }
    if matches!(method.as_str(), "GET" | "HEAD") {
        if mode != "packet-up" {
            return Err(invalid(path, "GET and HEAD require packet-up mode"));
        }
        if payload_placement.is_none() {
            return Err(invalid(path, "GET and HEAD require an explicit uplink payload placement"));
        }
        if payload_placement == Some(crate::UplinkDataPlacement::Body) {
            warnings.push(ConfigWarning {
                path,
                message: "an HTTP intermediary may reject or drop a GET or HEAD request body".into(),
            });
        }
    }
    Ok(Some(method))
}

fn normalize_uplink_method(method: String, path: &str) -> Result<String, ConfigError> {
    if method.is_empty() || !method.bytes().all(crate::ws::is_token) {
        return Err(invalid(path, "invalid HTTP method token"));
    }
    Ok([
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
    ]
    .into_iter()
    .find(|standard| method.eq_ignore_ascii_case(standard))
    .map_or(method, str::to_owned))
}

fn inbound_limits(
    mut limits: JsonObject,
    fields: &mut RawXhttp,
    versions: XhttpVersions,
    mode: &str,
    stream_up_keep_alive_secs: NativeXmuxRange,
    global_streams: u32,
) -> Result<NativeXhttpPlan, ConfigError> {
    let path = limits.field_path("maxRequestsPerConnection");
    let h1_only = versions == XhttpVersions::Single(XhttpHttpVersion::H1);
    let default = if h1_only { 250 } else { 100 };
    let mut max_requests_per_connection =
        scalar(&mut limits, "maxRequestsPerConnection")?.unwrap_or(default);
    if !h1_only && global_streams != 0 {
        max_requests_per_connection = max_requests_per_connection.min(global_streams);
    }
    let max_requests_per_connection = NonZeroU32::new(max_requests_per_connection)
        .ok_or_else(|| invalid(&path, "XHTTP request limit must be positive"))?;
    let headers = header_limits(&mut limits)?;
    let each_post_bytes = scalar(&mut limits, "maxEachPostBytes")?;
    if let Some(bytes) = each_post_bytes {
        let path = limits.field_path("maxEachPostBytes");
        validate_post_bytes(bytes, bytes, &path)?;
        fields.sc_max_each_post_bytes =
            Int32Range::from_native_bounds(bytes, bytes, &path)?;
    }
    let eff_each_post = u64::from(each_post_bytes.unwrap_or(1_000_000));
    let allows_packet_up = matches!(mode, "auto" | "packet-up");
    if let Some(posts) = scalar(&mut limits, "maxBufferedPosts")? {
        if posts == 0 {
            return Err(invalid(
                limits.field_path("maxBufferedPosts"),
                "buffered post limit must be positive",
            ));
        }
        fields.sc_max_buffered_posts = i64::from(posts);
    }
    let pending_path = limits.field_path("maxPendingSessions");
    let max_pending_sessions = NonZeroU32::new(
        scalar(&mut limits, "maxPendingSessions")?.unwrap_or(256),
    )
    .ok_or_else(|| invalid(&pending_path, "maxPendingSessions must be positive"))?;
    let timeout_path = limits.field_path("pendingTimeoutSecs");
    let pending_timeout_secs = NonZeroU32::new(
        scalar(&mut limits, "pendingTimeoutSecs")?.unwrap_or(30),
    )
    .ok_or_else(|| invalid(&timeout_path, "pendingTimeoutSecs must be positive"))?;
    let buf_path = limits.field_path("maxBufferedBytes");
    let max_buffered_bytes = match limits.take_exact("maxBufferedBytes") {
        Some(value) => NonZeroU64::new(integer(&buf_path, &value)?),
        None => NonZeroU64::new(33_554_432),
    }
    .ok_or_else(|| invalid(&buf_path, "maxBufferedBytes must be positive"))?;
    if allows_packet_up && max_buffered_bytes.get() < eff_each_post {
        return Err(invalid(
            &buf_path,
            "maxBufferedBytes must be at least maxEachPostBytes in packet-up modes",
        ));
    }
    let max_sessions = match scalar(&mut limits, "maxSessions")? {
        Some(v) => Some(
            NonZeroU32::new(v)
                .ok_or_else(|| invalid(limits.field_path("maxSessions"), "maxSessions must be positive"))?,
        ),
        None => None,
    };
    let sbuf_path = limits.field_path("maxSessionBufferedBytes");
    let max_session_buffered_bytes = match limits.take_exact("maxSessionBufferedBytes") {
        Some(value) => {
            let v = NonZeroU64::new(integer(&sbuf_path, &value)?)
                .ok_or_else(|| invalid(&sbuf_path, "maxSessionBufferedBytes must be positive"))?;
            if v > max_buffered_bytes {
                return Err(invalid(
                    &sbuf_path,
                    "maxSessionBufferedBytes cannot exceed maxBufferedBytes",
                ));
            }
            if allows_packet_up && v.get() < eff_each_post {
                return Err(invalid(
                    &sbuf_path,
                    "maxSessionBufferedBytes must be at least maxEachPostBytes in packet-up modes",
                ));
            }
            Some(v)
        }
        None => None,
    };
    limits.finish()?;
    Ok(NativeXhttpPlan::Inbound {
        versions,
        max_requests_per_connection,
        headers,
        inbound_limits: NativeXhttpInboundLimits {
            max_pending_sessions,
            pending_timeout_secs,
            max_buffered_bytes,
            max_sessions,
            max_session_buffered_bytes,
        },
        stream_up_keep_alive_secs,
    })
}

fn validate_post_bytes(min: u32, max: u32, path: &str) -> Result<(), ConfigError> {
    if min == 0 || i32::try_from(max).is_err() {
        return Err(invalid(
            path,
            "XHTTP post bytes must be positive and fit in a signed 32-bit integer",
        ));
    }
    Ok(())
}

fn header_limits(limits: &mut JsonObject) -> Result<NativeXhttpHeaderLimits, ConfigError> {
    let path = limits.field_path("maxHeaderBytes");
    let application = scalar(limits, "maxHeaderBytes")?.unwrap_or(8192);
    if application == 0 {
        return Err(invalid(
            &path,
            "XHTTP application header limit must be positive",
        ));
    }
    let protocol = application
        .checked_add(application.min(8192))
        .ok_or_else(|| {
            invalid(
                &path,
                "derived XHTTP protocol header limit exceeds the backend width",
            )
        })?
        .max(16_384);
    Ok(NativeXhttpHeaderLimits {
        application,
        protocol,
    })
}

fn parse_padding(
    mut padding: JsonObject,
    fields: &mut RawXhttp,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if let Some(value) = padding.take_exact("bytes") {
        let path = padding.field_path("bytes");
        let (min, max) = interval_or_scalar(value, &path, 1)?;
        if min == 0 || max > 65_536 {
            return Err(invalid(&path, "XHTTP padding bytes must be in 1..=65536"));
        }
        fields.x_padding_bytes = Int32Range::from_native_bounds(min, max, &path)?;
    }
    let obfs = optional_bool(&mut padding, "obfsMode")?.unwrap_or(false);
    fields.x_padding_obfs_mode = obfs;
    if let Some(method) = optional_string(&mut padding, "method")? {
        match method.as_str() {
            "repeat-x" => {}
            "tokenish" if obfs => {}
            "tokenish" => {
                return Err(invalid(
                    padding.field_path("method"),
                    "tokenish requires obfsMode true",
                ));
            }
            _ => {
                return Err(invalid(
                    padding.field_path("method"),
                    "unknown XHTTP padding method",
                ));
            }
        }
        fields.x_padding_method = method;
    }
    for (field, legacy) in [
        ("placement", "xPaddingPlacement"),
        ("key", "xPaddingKey"),
        ("header", "xPaddingHeader"),
    ] {
        let Some(value) = optional_string(&mut padding, field)? else {
            continue;
        };
        let path = padding.field_path(field);
        if field == "placement"
            && !matches!(
                value.as_str(),
                "queryInHeader" | "header" | "cookie" | "query"
            )
        {
            return Err(invalid(path, "unknown XHTTP padding placement"));
        }
        if obfs {
            if field != "placement" && (value.is_empty() || !value.bytes().all(crate::ws::is_token))
            {
                return Err(invalid(path, "XHTTP padding names must be HTTP tokens"));
            }
            match legacy {
                "xPaddingPlacement" => fields.x_padding_placement = value,
                "xPaddingKey" => fields.x_padding_key = value,
                "xPaddingHeader" => fields.x_padding_header = value,
                _ => return Err(invalid(path, "unknown XHTTP padding field")),
            }
        } else {
            warnings.push(ConfigWarning {
                path,
                message: "padding field is ignored while obfsMode is false".into(),
            });
        }
    }
    padding.finish()
}

struct XmuxProjection {
    plan: NativeXmuxPlan,
    infeasible: Option<ConfigError>,
}

pub(super) fn single_socket_capacity_error() -> ConfigError {
    invalid(
        "$.general.limits.maxOutboundConnections",
        "cannot fit the initial XHTTP requests in one physical socket",
    )
}

/// Validates `general.limits.maxOutboundConnections == 1` feasibility for a main XHTTP outbound
/// after `dial.detour` is finalized.
pub(super) fn enforce_single_socket_feasibility(
    xhttp: &mut crate::XhttpPlan,
    has_independent_download: bool,
    has_detour: bool,
    general_limits: GeneralLimits,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if general_limits.max_outbound_connections != 1
        || has_detour
        || has_independent_download
        || xhttp.mode() == crate::XhttpMode::StreamOne
    {
        return Ok(());
    }
    let has_hopping = xhttp
        .native_quic()
        .is_some_and(|quic| quic.hopping.is_some());
    let Some(native) = xhttp.native_mut() else {
        return Ok(());
    };
    let is_split = |xmux: &NativeXmuxPlan| {
        matches!(
            xmux.capacity,
            NativeXmuxCapacity::Multiplexed {
                max_streams_per_connection: 1,
                ..
            }
        )
    };
    match native {
        NativeXhttpPlan::Outbound { version, xmux } => {
            let blocked = *version == XhttpHttpVersion::H1
                || (*version == XhttpHttpVersion::H2 && is_split(xmux))
                || (*version == XhttpHttpVersion::H3 && has_hopping && is_split(xmux));
            if blocked {
                return Err(single_socket_capacity_error());
            }
        }
        NativeXhttpPlan::Negotiated { h1, h2 } => {
            let h2_blocked = h2.as_ref().is_none_or(is_split);
            if h2_blocked {
                return Err(single_socket_capacity_error());
            }
            if h1.take().is_some() {
                warnings.push(ConfigWarning {
                    path: "$.general.limits.maxOutboundConnections".to_owned(),
                    message: "negotiated H1 cannot fit the initial XHTTP requests".into(),
                });
            }
        }
        NativeXhttpPlan::Inbound { .. } => {}
    }
    Ok(())
}

impl XmuxProjection {
    fn required(self) -> Result<NativeXmuxPlan, ConfigError> {
        self.infeasible.map_or(Ok(self.plan), Err)
    }

    fn candidate(
        self,
        message: &'static str,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Option<NativeXmuxPlan> {
        match self.infeasible {
            None => Some(self.plan),
            Some(error) => {
                warnings.push(ConfigWarning {
                    path: error.path().to_owned(),
                    message: message.into(),
                });
                None
            }
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "XMUX parser validates mutually exclusive H1 and H2/H3 pooling caps and watermark bounds"
)]
fn parse_xmux(
    mut xmux: JsonObject,
    version: XhttpHttpVersion,
    minimum_requests: u32,
    general_limits: GeneralLimits,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<XmuxProjection, ConfigError> {
    let mut split_across_connections = false;
    let mut infeasible = None;
    let (capacity, default_watermark, max_streams_per_connection) = match version {
        XhttpHttpVersion::H1 => {
            let max_entries = range(&mut xmux, "maxEntries")?.unwrap_or(NativeXmuxRange::fixed(1));
            let max_connections_per_entry =
                scalar(&mut xmux, "maxConnectionsPerEntry")?.unwrap_or(6);
            if max_connections_per_entry != 0 && max_connections_per_entry < minimum_requests {
                infeasible = Some(invalid(
                    xmux.field_path("maxConnectionsPerEntry"),
                    "split XHTTP modes require two connections in one H1 entry",
                ));
            }
            (
                NativeXmuxCapacity::H1 {
                    max_entries,
                    max_connections_per_entry,
                },
                NativeXmuxRange::fixed(0),
                0,
            )
        }
        XhttpHttpVersion::H2 | XhttpHttpVersion::H3 => {
            let h2 = version == XhttpHttpVersion::H2;
            let mut max_connections = range(&mut xmux, "maxConnections")?
                .unwrap_or(NativeXmuxRange::fixed(if h2 { 3 } else { 2 }));
            let local_streams = scalar(&mut xmux, "maxStreamsPerConnection")?.unwrap_or(0);
            let max_streams_per_connection = match (general_limits.max_streams_per_connection, local_streams) {
                (0, limit) | (limit, 0) => limit,
                (global, local) => global.min(local),
            };
            if max_streams_per_connection != 0 && max_streams_per_connection < minimum_requests {
                let required = minimum_requests.div_ceil(max_streams_per_connection);
                split_across_connections = true;
                if max_connections.max != 0 && max_connections.min < required {
                    let path = xmux.field_path("maxConnections");
                    if max_connections.max < required {
                        infeasible = Some(invalid(
                            &path,
                            "XHTTP request slots require two HTTP connections",
                        ));
                    } else {
                        warnings.push(ConfigWarning {
                            path,
                            message: "maxConnections range raised to fit both XHTTP request slots".into(),
                        });
                        max_connections.min = required;
                    }
                }
            }
            let watermark = if h2 {
                NativeXmuxRange { min: 32, max: 64 }
            } else {
                NativeXmuxRange { min: 64, max: 96 }
            };
            (
                NativeXmuxCapacity::Multiplexed {
                    max_connections,
                    max_streams_per_connection,
                },
                watermark,
                max_streams_per_connection,
            )
        }
    };
    let explicit_watermark = range(&mut xmux, "scaleUpStreams")?;
    let mut scale_up_streams = explicit_watermark.unwrap_or(default_watermark);
    if max_streams_per_connection != 0 {
        let path = xmux.field_path("scaleUpStreams");
        if scale_up_streams.min > max_streams_per_connection && explicit_watermark.is_some() {
            return Err(invalid(
                &path,
                "scale-up minimum exceeds the per-connection request limit",
            ));
        }
        if scale_up_streams.max > max_streams_per_connection && explicit_watermark.is_some() {
            warnings.push(ConfigWarning {
                path,
                message: "scale-up range clipped by the per-connection request limit".into(),
            });
        }
        scale_up_streams.min = scale_up_streams.min.min(max_streams_per_connection);
        scale_up_streams.max = scale_up_streams.max.min(max_streams_per_connection);
    }
    let max_reuse_times = range(&mut xmux, "maxReuseTimes")?.unwrap_or(NativeXmuxRange::fixed(0));
    let initial_requests = if split_across_connections {
        1
    } else {
        minimum_requests
    };
    let max_requests = request_lifetime(&mut xmux, initial_requests, &mut infeasible, warnings)?;
    let max_reusable_secs = range(&mut xmux, "maxReusableSecs")?.unwrap_or(NativeXmuxRange {
        min: 1800,
        max: 3000,
    });
    let keep_alive = scalar(&mut xmux, "keepAliveSecs")?;
    xmux.finish()?;
    Ok(XmuxProjection {
        plan: NativeXmuxPlan {
            capacity,
            split_across_connections,
            scale_up_streams,
            max_reuse_times,
            max_requests,
            max_reusable_secs,
            configured_keep_alive_secs: keep_alive,
        },
        infeasible,
    })
}

fn request_lifetime(
    xmux: &mut JsonObject,
    minimum_requests: u32,
    infeasible: &mut Option<ConfigError>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeXmuxRange, ConfigError> {
    let mut requests =
        range(xmux, "maxRequests")?.unwrap_or(NativeXmuxRange { min: 600, max: 900 });
    if requests.max != 0 {
        let path = xmux.field_path("maxRequests");
        if requests.max < minimum_requests {
            infeasible.get_or_insert_with(|| {
                invalid(
                    &path,
                    "request lifetime budget is smaller than the initial request pair",
                )
            });
        } else if requests.min < minimum_requests {
            warnings.push(ConfigWarning {
                path,
                message: "request lifetime range clipped to fit the initial requests".into(),
            });
            requests.min = minimum_requests;
        }
    }
    Ok(requests)
}

fn scalar(object: &mut JsonObject, field: &str) -> Result<Option<u32>, ConfigError> {
    let path = object.field_path(field);
    object
        .take_exact(field)
        .map(|value| integer32(&value, &path))
        .transpose()
}

fn integer32(value: &Value, path: &str) -> Result<u32, ConfigError> {
    u32::try_from(integer(path, value)?)
        .map_err(|_| invalid(path, "integer exceeds the format's u32 limit"))
}

fn range(object: &mut JsonObject, field: &str) -> Result<Option<NativeXmuxRange>, ConfigError> {
    let path = object.field_path(field);
    let Some(value) = object.take_exact(field) else {
        return Ok(None);
    };
    let (min, max) = interval_or_scalar(value, &path, 1)?;
    if i32::try_from(max).is_err() {
        return Err(invalid(
            &path,
            "XMUX range exceeds the runtime integer limit",
        ));
    }
    Ok(Some(NativeXmuxRange { min, max }))
}

pub(super) fn interval_or_scalar(
    value: Value,
    path: &str,
    minimum_range: u32,
) -> Result<(u32, u32), ConfigError> {
    if value.is_number() {
        let value = integer32(&value, path)?;
        return Ok((value, value));
    }
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let min = integer32(&required(&mut object, "min")?, &object.field_path("min"))?;
    let max = integer32(&required(&mut object, "max")?, &object.field_path("max"))?;
    object.finish()?;
    if min < minimum_range || max < min {
        let reason = if minimum_range == 0 {
            "expected an inclusive nonnegative range with min <= max"
        } else {
            "expected an inclusive positive range with min <= max"
        };
        return Err(invalid(path, reason));
    }
    Ok((min, max))
}
