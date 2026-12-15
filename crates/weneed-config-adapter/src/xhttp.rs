// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use crate::json::field_path;
use crate::{ConfigError, ConfigErrorKind, Int32Range};

const MIN_SESSION_ID_ROOM: u128 = 2_147_483_648;

/// Validated XHTTP operating mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

/// Placement shared by session identifiers and packet sequence numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataPlacement {
    Path,
    Cookie,
    Header,
    Query,
}

/// Placement of generated XHTTP padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingPlacement {
    Cookie,
    Header,
    Query,
    QueryInHeader,
}

/// Padding byte generation method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingMethod {
    RepeatX,
    Tokenish,
}

/// Placement of packet-up payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UplinkDataPlacement {
    Auto,
    Body,
    Cookie,
    Header,
}

/// Validated padding policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaddingPlan {
    bytes: Int32Range,
    obfs_mode: bool,
    key: String,
    header: String,
    placement: PaddingPlacement,
    method: PaddingMethod,
}

impl PaddingPlan {
    #[must_use]
    pub const fn bytes(&self) -> Int32Range {
        self.bytes
    }

    #[must_use]
    pub const fn obfs_mode(&self) -> bool {
        self.obfs_mode
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub fn header(&self) -> &str {
        &self.header
    }

    #[must_use]
    pub const fn placement(&self) -> PaddingPlacement {
        self.placement
    }

    #[must_use]
    pub const fn method(&self) -> PaddingMethod {
        self.method
    }
}

/// One validated session-ID or sequence placement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataFieldPlan {
    placement: MetadataPlacement,
    key: String,
}

impl MetadataFieldPlan {
    #[must_use]
    pub const fn placement(&self) -> MetadataPlacement {
        self.placement
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

/// Validated XHTTP session and sequence metadata policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XhttpMetadataPlan {
    session: MetadataFieldPlan,
    sequence: MetadataFieldPlan,
    session_id_table: Option<String>,
    session_id_length: Int32Range,
}

impl XhttpMetadataPlan {
    #[must_use]
    pub const fn session(&self) -> &MetadataFieldPlan {
        &self.session
    }

    #[must_use]
    pub const fn sequence(&self) -> &MetadataFieldPlan {
        &self.sequence
    }

    /// Returns the expanded custom/predefined alphabet. `None` selects UUIDs.
    #[must_use]
    pub fn session_id_table(&self) -> Option<&str> {
        self.session_id_table.as_deref()
    }

    #[must_use]
    pub const fn session_id_length(&self) -> Int32Range {
        self.session_id_length
    }
}

/// Validated packet-up request policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UplinkPlan {
    http_method: String,
    data_placement: UplinkDataPlacement,
    data_key: String,
    default_data_key: bool,
    chunk_size: Int32Range,
}

impl UplinkPlan {
    #[must_use]
    pub fn http_method(&self) -> &str {
        &self.http_method
    }

    #[must_use]
    pub const fn data_placement(&self) -> UplinkDataPlacement {
        self.data_placement
    }

    #[must_use]
    pub fn data_key(&self) -> &str {
        &self.data_key
    }

    /// Whether the configuration uses the protocol's default data prefix.
    #[must_use]
    pub const fn uses_default_data_key(&self) -> bool {
        self.default_data_key
    }

    #[must_use]
    pub const fn chunk_size(&self) -> Int32Range {
        self.chunk_size
    }
}

/// Validated stream-up batching policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamUpPlan {
    max_each_post_bytes: Int32Range,
    min_posts_interval_ms: Int32Range,
    max_buffered_posts: i64,
    server_secs: Int32Range,
}

impl StreamUpPlan {
    #[must_use]
    pub const fn max_each_post_bytes(&self) -> Int32Range {
        self.max_each_post_bytes
    }

    #[must_use]
    pub const fn min_posts_interval_ms(&self) -> Int32Range {
        self.min_posts_interval_ms
    }

    #[must_use]
    pub const fn max_buffered_posts(&self) -> i64 {
        self.max_buffered_posts
    }

    #[must_use]
    pub const fn server_secs(&self) -> Int32Range {
        self.server_secs
    }
}

/// Native XHTTP per-request header and Cookie requirements.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct XhttpRequestHeaders {
    fields: BTreeMap<String, Vec<String>>,
    cookie_groups: Vec<BTreeMap<String, String>>,
}

impl XhttpRequestHeaders {
    pub(crate) fn new(
        fields: BTreeMap<String, Vec<String>>,
        cookie_groups: Vec<BTreeMap<String, String>>,
    ) -> Self {
        Self { fields, cookie_groups }
    }

    /// Each field requires at least one of its declared values.
    #[must_use]
    pub const fn fields(&self) -> &BTreeMap<String, Vec<String>> {
        &self.fields
    }

    /// The Cookie field requires every pair in at least one of these groups.
    #[must_use]
    pub fn cookie_groups(&self) -> &[BTreeMap<String, String>] {
        &self.cookie_groups
    }
}

impl std::fmt::Debug for XhttpRequestHeaders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("XhttpRequestHeaders")
            .field("field_count", &self.fields.len())
            .field("cookie_group_count", &self.cookie_groups.len())
            .finish()
    }
}

/// Native XHTTP response fields. Values in each field keep declaration order.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct XhttpResponseHeaders(BTreeMap<String, Vec<String>>);

impl XhttpResponseHeaders {
    pub(crate) fn new(fields: BTreeMap<String, Vec<String>>) -> Self {
        Self(fields)
    }

    /// Original HTTP field names with their ordered response values.
    #[must_use]
    pub const fn fields(&self) -> &BTreeMap<String, Vec<String>> {
        &self.0
    }
}

impl std::fmt::Debug for XhttpResponseHeaders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("XhttpResponseHeaders")
            .field("field_count", &self.0.len())
            .finish()
    }
}

/// Fully validated XHTTP JSON plan for the implemented transport surface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XhttpPlan {
    host: String,
    path: String,
    mode: XhttpMode,
    headers: BTreeMap<String, String>,
    padding: PaddingPlan,
    metadata: XhttpMetadataPlan,
    uplink: UplinkPlan,
    stream_up: StreamUpPlan,
    no_grpc_header: bool,
    no_sse_header: bool,
    server_max_header_bytes: i32,
    native: Option<crate::NativeXhttpPlan>,
    inbound_hosts: Vec<String>,
    outbound_multi_headers: BTreeMap<String, Vec<String>>,
    request_headers: XhttpRequestHeaders,
    response_headers: XhttpResponseHeaders,
    allowed_uplink_methods: Vec<String>,
    outbound_header_limits: Option<crate::NativeXhttpHeaderLimits>,
    packet_pipeline_depth: Option<NonZeroU32>,
    native_quic: Option<crate::NativeXhttpQuicPlan>,
}

impl XhttpPlan {
    pub(crate) fn with_native(mut self, native: crate::NativeXhttpPlan) -> Self {
        self.native = Some(native);
        self
    }

    pub(crate) fn with_native_headers(
        mut self,
        request_headers: XhttpRequestHeaders,
        response_headers: XhttpResponseHeaders,
    ) -> Self {
        self.request_headers = request_headers;
        self.response_headers = response_headers;
        self
    }

    pub(crate) fn with_native_methods(
        mut self,
        outbound: Option<String>,
        allowed: Vec<String>,
    ) -> Self {
        if let Some(method) = outbound {
            self.uplink.http_method = method;
        }
        self.allowed_uplink_methods = allowed;
        self
    }

    pub(crate) fn with_outbound_header_limits(
        mut self,
        limits: Option<crate::NativeXhttpHeaderLimits>,
    ) -> Self {
        self.outbound_header_limits = limits;
        self
    }

    /// Header budgets to enforce when shaping the native outbound request.
    #[must_use]
    pub const fn outbound_header_limits(&self) -> Option<crate::NativeXhttpHeaderLimits> {
        self.outbound_header_limits
    }

    pub(crate) fn with_packet_pipeline_depth(mut self, depth: Option<NonZeroU32>) -> Self {
        self.packet_pipeline_depth = depth;
        self
    }

    pub(crate) fn with_native_quic(
        mut self,
        quic: Option<crate::NativeXhttpQuicPlan>,
    ) -> Self {
        self.native_quic = quic;
        self
    }

    pub(crate) fn with_native_hosts(mut self, hosts: Vec<String>) -> Self {
        self.inbound_hosts = hosts;
        self
    }

    pub(crate) fn with_native_outbound_headers(
        mut self,
        headers: BTreeMap<String, Vec<String>>,
    ) -> Self {
        self.outbound_multi_headers = headers;
        self
    }

    /// Validated native `host` entries configured on an inbound XHTTP transport.
    #[must_use]
    pub fn inbound_hosts(&self) -> &[String] {
        &self.inbound_hosts
    }

    /// Effective outbound custom headers preserving multi-value entries in order.
    #[must_use]
    pub fn outbound_header_fields(&self) -> Vec<(&str, &str)> {
        if self.outbound_multi_headers.is_empty() {
            self.headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect()
        } else {
            let mut out = Vec::new();
            for (name, values) in &self.outbound_multi_headers {
                for value in values {
                    out.push((name.as_str(), value.as_str()));
                }
            }
            out
        }
    }

    /// Validated native inbound XHTTP buffering and pending-session budgets.
    #[must_use]
    pub const fn native_inbound_limits(&self) -> Option<crate::NativeXhttpInboundLimits> {
        match self.native {
            Some(crate::NativeXhttpPlan::Inbound { inbound_limits, .. }) => Some(inbound_limits),
            _ => None,
        }
    }

    /// Validated native `streamUpKeepAliveSecs` interval (`0..=0` disables keepalive).
    #[must_use]
    pub const fn native_stream_up_keep_alive(&self) -> Option<crate::NativeXmuxRange> {
        match self.native {
            Some(crate::NativeXhttpPlan::Inbound {
                stream_up_keep_alive_secs,
                ..
            }) => Some(stream_up_keep_alive_secs),
            _ => None,
        }
    }

    /// Validated native `quic` tuning/congestion/hopping plan on `xhttp(h3)`.
    #[must_use]
    pub const fn native_quic(&self) -> Option<&crate::NativeXhttpQuicPlan> {
        self.native_quic.as_ref()
    }

    /// Explicit in-flight POST limit of a native packet-up upload leg.
    #[must_use]
    pub const fn packet_pipeline_depth(&self) -> Option<NonZeroU32> {
        self.packet_pipeline_depth
    }

    /// The native inbound uplink whitelist. An empty list uses the mode defaults.
    #[must_use]
    pub fn allowed_uplink_methods(&self) -> &[String] {
        &self.allowed_uplink_methods
    }

    /// Requirements applied to native inbound requests before session admission.
    #[must_use]
    pub const fn request_headers(&self) -> &XhttpRequestHeaders {
        &self.request_headers
    }

    /// Extra fields applied to native inbound responses.
    #[must_use]
    pub const fn response_headers(&self) -> &XhttpResponseHeaders {
        &self.response_headers
    }

    #[must_use]
    pub const fn native(&self) -> Option<crate::NativeXhttpPlan> {
        self.native
    }

    pub(crate) fn native_mut(&mut self) -> Option<&mut crate::NativeXhttpPlan> {
        self.native.as_mut()
    }

    /// Request-head limits of a native XHTTP listener.
    #[must_use]
    pub const fn native_header_limits(&self) -> Option<crate::NativeXhttpHeaderLimits> {
        match self.native {
            Some(crate::NativeXhttpPlan::Inbound { headers, .. }) => Some(headers),
            _ => None,
        }
    }
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub const fn mode(&self) -> XhttpMode {
        self.mode
    }

    #[must_use]
    pub const fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    #[must_use]
    pub const fn padding(&self) -> &PaddingPlan {
        &self.padding
    }

    #[must_use]
    pub const fn metadata(&self) -> &XhttpMetadataPlan {
        &self.metadata
    }

    #[must_use]
    pub const fn uplink(&self) -> &UplinkPlan {
        &self.uplink
    }

    #[must_use]
    pub const fn stream_up(&self) -> &StreamUpPlan {
        &self.stream_up
    }

    #[must_use]
    pub const fn no_grpc_header(&self) -> bool {
        self.no_grpc_header
    }

    #[must_use]
    pub const fn no_sse_header(&self) -> bool {
        self.no_sse_header
    }

    #[must_use]
    pub const fn server_max_header_bytes(&self) -> i32 {
        self.server_max_header_bytes
    }
}

pub(crate) fn validate_native_xhttp(raw: RawXhttp) -> Result<XhttpPlan, ConfigError> {
    validate_xhttp(raw)
}

pub(crate) struct RawXhttp {
    pub(crate) source_path: String,
    pub(crate) mode_path: String,
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) mode: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) x_padding_bytes: Int32Range,
    pub(crate) x_padding_obfs_mode: bool,
    pub(crate) x_padding_key: String,
    pub(crate) x_padding_header: String,
    pub(crate) x_padding_placement: String,
    pub(crate) x_padding_method: String,
    pub(crate) uplink_http_method: String,
    pub(crate) session_id_placement: String,
    pub(crate) session_id_key: String,
    pub(crate) session_id_table: String,
    pub(crate) session_id_length: Int32Range,
    pub(crate) seq_placement: String,
    pub(crate) seq_key: String,
    pub(crate) uplink_data_placement: String,
    pub(crate) uplink_data_key: String,
    pub(crate) uplink_chunk_size: Int32Range,
    pub(crate) no_grpc_header: bool,
    pub(crate) no_sse_header: bool,
    pub(crate) sc_max_each_post_bytes: Int32Range,
    pub(crate) sc_min_posts_interval_ms: Int32Range,
    pub(crate) sc_max_buffered_posts: i64,
    pub(crate) sc_stream_up_server_secs: Int32Range,
    pub(crate) server_max_header_bytes: i32,
    pub(crate) stable_egress_mode: String,
}

impl RawXhttp {
    pub(crate) fn empty(path: String) -> Self {
        Self {
            mode_path: field_path(&path, "mode"),
            source_path: path,
            host: String::new(),
            path: String::new(),
            mode: String::new(),
            headers: BTreeMap::new(),
            x_padding_bytes: Int32Range::default(),
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: String::new(),
            x_padding_method: String::new(),
            uplink_http_method: String::new(),
            session_id_placement: String::new(),
            session_id_key: String::new(),
            session_id_table: String::new(),
            session_id_length: Int32Range::default(),
            seq_placement: String::new(),
            seq_key: String::new(),
            uplink_data_placement: String::new(),
            uplink_data_key: String::new(),
            uplink_chunk_size: Int32Range::default(),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: Int32Range::default(),
            sc_min_posts_interval_ms: Int32Range::default(),
            sc_max_buffered_posts: 0,
            sc_stream_up_server_secs: Int32Range::default(),
            server_max_header_bytes: 0,
            stable_egress_mode: String::new(),
        }
    }
}

fn validate_xhttp(mut raw: RawXhttp) -> Result<XhttpPlan, ConfigError> {
    let mode = parse_mode(&raw.mode, &raw.mode_path)?;
    validate_headers(&raw)?;
    let padding = validate_padding(&mut raw)?;
    let uplink = validate_uplink(&mut raw, mode)?;
    let metadata = validate_metadata(&mut raw)?;
    validate_transport_limits(&raw)?;
    validate_stable_egress(&raw)?;

    Ok(XhttpPlan {
        native: None,
        inbound_hosts: Vec::new(),
        outbound_multi_headers: BTreeMap::new(),
        request_headers: XhttpRequestHeaders::default(),
        response_headers: XhttpResponseHeaders::default(),
        allowed_uplink_methods: Vec::new(),
        outbound_header_limits: None,
        packet_pipeline_depth: None,
        native_quic: None,
        host: raw.host,
        path: raw.path,
        mode,
        headers: raw.headers,
        padding,
        metadata,
        uplink,
        stream_up: StreamUpPlan {
            max_each_post_bytes: raw.sc_max_each_post_bytes,
            min_posts_interval_ms: raw.sc_min_posts_interval_ms,
            max_buffered_posts: raw.sc_max_buffered_posts,
            server_secs: raw.sc_stream_up_server_secs,
        },
        no_grpc_header: raw.no_grpc_header,
        no_sse_header: raw.no_sse_header,
        server_max_header_bytes: raw.server_max_header_bytes,
    })
}

fn validate_stable_egress(raw: &RawXhttp) -> Result<(), ConfigError> {
    match raw.stable_egress_mode.as_str() {
        "" | "off" => Ok(()),
        _ => Err(ConfigError::new(
            field_path(&raw.source_path, "stableEgressMode"),
            ConfigErrorKind::InvalidValue {
                reason: "stable egress requires an unsupported control plane",
            },
        )),
    }
}

fn validate_headers(raw: &RawXhttp) -> Result<(), ConfigError> {
    if let Some(host_header) = raw
        .headers
        .keys()
        .find(|name| name.eq_ignore_ascii_case("host"))
    {
        return Err(ConfigError::new(
            field_path(&field_path(&raw.source_path, "headers"), host_header),
            ConfigErrorKind::InvalidValue {
                reason: "headers cannot contain Host",
            },
        ));
    }
    Ok(())
}

fn validate_padding(raw: &mut RawXhttp) -> Result<PaddingPlan, ConfigError> {
    if raw.x_padding_bytes != Int32Range::default()
        && (raw.x_padding_bytes.from() <= 0 || raw.x_padding_bytes.to() <= 0)
    {
        return Err(invalid_field(
            &raw.source_path,
            "xPaddingBytes",
            "xPaddingBytes cannot contain non-positive bounds",
        ));
    }

    if raw.x_padding_key.is_empty() {
        "x_padding".clone_into(&mut raw.x_padding_key);
    }
    if raw.x_padding_header.is_empty() {
        "X-Padding".clone_into(&mut raw.x_padding_header);
    }
    let placement = parse_padding_placement(
        &raw.x_padding_placement,
        &field_path(&raw.source_path, "xPaddingPlacement"),
    )?;
    let method = parse_padding_method(
        &raw.x_padding_method,
        &field_path(&raw.source_path, "xPaddingMethod"),
    )?;

    Ok(PaddingPlan {
        bytes: raw.x_padding_bytes,
        obfs_mode: raw.x_padding_obfs_mode,
        key: std::mem::take(&mut raw.x_padding_key),
        header: std::mem::take(&mut raw.x_padding_header),
        placement,
        method,
    })
}

fn validate_uplink(raw: &mut RawXhttp, mode: XhttpMode) -> Result<UplinkPlan, ConfigError> {
    let data_placement = parse_uplink_data_placement(
        &raw.uplink_data_placement,
        &field_path(&raw.source_path, "uplinkDataPlacement"),
    )?;
    if matches!(
        data_placement,
        UplinkDataPlacement::Cookie | UplinkDataPlacement::Header
    ) && mode != XhttpMode::PacketUp
    {
        return Err(invalid_field(
            &raw.source_path,
            "uplinkDataPlacement",
            "cookie/header uplink data placement requires packet-up mode",
        ));
    }

    if raw.uplink_http_method.is_empty() {
        "POST".clone_into(&mut raw.uplink_http_method);
    } else {
        raw.uplink_http_method = raw.uplink_http_method.to_uppercase();
    }
    if raw.uplink_http_method == "GET" && mode != XhttpMode::PacketUp {
        return Err(invalid_field(
            &raw.source_path,
            "uplinkHTTPMethod",
            "GET uplink method requires packet-up mode",
        ));
    }

    let default_data_key = raw.uplink_data_key.is_empty();
    if default_data_key {
        let default_key = match data_placement {
            UplinkDataPlacement::Cookie => "x_data",
            UplinkDataPlacement::Auto | UplinkDataPlacement::Header => "X-Data",
            UplinkDataPlacement::Body => "",
        };
        default_key.clone_into(&mut raw.uplink_data_key);
    }

    Ok(UplinkPlan {
        http_method: std::mem::take(&mut raw.uplink_http_method),
        data_placement,
        data_key: std::mem::take(&mut raw.uplink_data_key),
        default_data_key,
        chunk_size: raw.uplink_chunk_size,
    })
}

fn validate_metadata(raw: &mut RawXhttp) -> Result<XhttpMetadataPlan, ConfigError> {
    let session_placement = parse_metadata_placement(
        &raw.session_id_placement,
        &field_path(&raw.source_path, "sessionIDPlacement"),
    )?;
    let sequence_placement = parse_metadata_placement(
        &raw.seq_placement,
        &field_path(&raw.source_path, "seqPlacement"),
    )?;
    fill_metadata_key(&mut raw.session_id_key, session_placement, true);
    fill_metadata_key(&mut raw.seq_key, sequence_placement, false);

    let session_id_table = validate_session_id_table(
        &raw.source_path,
        &raw.session_id_table,
        raw.session_id_length,
    )?;

    Ok(XhttpMetadataPlan {
        session: MetadataFieldPlan {
            placement: session_placement,
            key: std::mem::take(&mut raw.session_id_key),
        },
        sequence: MetadataFieldPlan {
            placement: sequence_placement,
            key: std::mem::take(&mut raw.seq_key),
        },
        session_id_table,
        session_id_length: raw.session_id_length,
    })
}

fn validate_transport_limits(raw: &RawXhttp) -> Result<(), ConfigError> {
    if raw.server_max_header_bytes < 0 {
        return Err(invalid_field(
            &raw.source_path,
            "serverMaxHeaderBytes",
            "serverMaxHeaderBytes cannot be negative",
        ));
    }
    Ok(())
}

fn parse_mode(value: &str, path: &str) -> Result<XhttpMode, ConfigError> {
    match value {
        "" | "auto" => Ok(XhttpMode::Auto),
        "packet-up" => Ok(XhttpMode::PacketUp),
        "stream-up" => Ok(XhttpMode::StreamUp),
        "stream-one" => Ok(XhttpMode::StreamOne),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unsupported XHTTP mode",
            },
        )),
    }
}

fn parse_padding_placement(value: &str, path: &str) -> Result<PaddingPlacement, ConfigError> {
    match value {
        "" | "queryInHeader" => Ok(PaddingPlacement::QueryInHeader),
        "cookie" => Ok(PaddingPlacement::Cookie),
        "header" => Ok(PaddingPlacement::Header),
        "query" => Ok(PaddingPlacement::Query),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unsupported padding placement",
            },
        )),
    }
}

fn parse_padding_method(value: &str, path: &str) -> Result<PaddingMethod, ConfigError> {
    match value {
        "" | "repeat-x" => Ok(PaddingMethod::RepeatX),
        "tokenish" => Ok(PaddingMethod::Tokenish),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unsupported padding method",
            },
        )),
    }
}

fn parse_uplink_data_placement(
    value: &str,
    path: &str,
) -> Result<UplinkDataPlacement, ConfigError> {
    match value {
        "" | "auto" => Ok(UplinkDataPlacement::Auto),
        "body" => Ok(UplinkDataPlacement::Body),
        "cookie" => Ok(UplinkDataPlacement::Cookie),
        "header" => Ok(UplinkDataPlacement::Header),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unsupported uplink data placement",
            },
        )),
    }
}

fn parse_metadata_placement(value: &str, path: &str) -> Result<MetadataPlacement, ConfigError> {
    match value {
        "" | "path" => Ok(MetadataPlacement::Path),
        "cookie" => Ok(MetadataPlacement::Cookie),
        "header" => Ok(MetadataPlacement::Header),
        "query" => Ok(MetadataPlacement::Query),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unsupported metadata placement",
            },
        )),
    }
}

fn fill_metadata_key(key: &mut String, placement: MetadataPlacement, session: bool) {
    if !key.is_empty() || placement == MetadataPlacement::Path {
        return;
    }
    match (placement, session) {
        (MetadataPlacement::Header, true) => "X-Session",
        (MetadataPlacement::Header, false) => "X-Seq",
        (_, true) => "x_session",
        (_, false) => "x_seq",
    }
    .clone_into(key);
}

fn validate_session_id_table(
    path: &str,
    configured: &str,
    length: Int32Range,
) -> Result<Option<String>, ConfigError> {
    if configured.is_empty() {
        return Ok(None);
    }
    let table = predefined_table(configured)
        .unwrap_or(configured)
        .to_owned();
    if !table.is_ascii() {
        return Err(invalid_field(
            path,
            "sessionIDTable",
            "sessionIDTable must contain only ASCII characters",
        ));
    }
    if length.from() <= 0 {
        return Err(invalid_field(
            path,
            "sessionIDLength",
            "sessionIDLength lower bound must be greater than zero",
        ));
    }
    if !session_room_is_sufficient(table.len(), length.from(), length.to()) {
        return Err(invalid_field(
            path,
            "sessionIDTable",
            "sessionIDTable and sessionIDLength provide too little identifier space",
        ));
    }
    Ok(Some(table))
}

fn predefined_table(name: &str) -> Option<&'static str> {
    match name {
        "ALPHABET" => Some("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        "Alphabet" => Some("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
        "BASE36" => Some("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        "Base62" => Some("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
        "HEX" => Some("0123456789ABCDEF"),
        "alphabet" => Some("abcdefghijklmnopqrstuvwxyz"),
        "base36" => Some("0123456789abcdefghijklmnopqrstuvwxyz"),
        "hex" => Some("0123456789abcdef"),
        "number" => Some("0123456789"),
        _ => None,
    }
}

fn session_room_is_sufficient(table_size: usize, from: i32, to: i32) -> bool {
    if table_size == 0 || from <= 0 || to < from {
        return false;
    }
    let base = table_size as u128;
    if base == 1 {
        let Ok(count) = u128::try_from(i64::from(to) - i64::from(from) + 1) else {
            return false;
        };
        return count >= MIN_SESSION_ID_ROOM;
    }

    let mut exponent = i64::from(from);
    let end = i64::from(to);
    let mut term = capped_pow(base, from.cast_unsigned(), MIN_SESSION_ID_ROOM);
    let mut sum = 0_u128;
    while exponent <= end && sum < MIN_SESSION_ID_ROOM {
        sum = sum.saturating_add(term).min(MIN_SESSION_ID_ROOM);
        term = term.saturating_mul(base).min(MIN_SESSION_ID_ROOM);
        exponent += 1;
    }
    sum >= MIN_SESSION_ID_ROOM
}

fn capped_pow(mut base: u128, mut exponent: u32, cap: u128) -> u128 {
    let mut result = 1_u128;
    while exponent != 0 {
        if exponent & 1 == 1 {
            result = result.saturating_mul(base).min(cap);
        }
        exponent >>= 1;
        if exponent != 0 {
            base = base.saturating_mul(base).min(cap);
        }
    }
    result
}

fn invalid_field(path: &str, field: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(
        field_path(path, field),
        ConfigErrorKind::InvalidValue { reason },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw() -> RawXhttp {
        RawXhttp::empty("$".to_owned())
    }

    fn validate(raw: RawXhttp) -> Result<XhttpPlan, ConfigError> {
        validate_native_xhttp(raw)
    }

    fn range(left: u32, right: u32) -> Int32Range {
        Int32Range::from_native_bounds(left, right, "$").expect("valid test range")
    }

    #[test]
    fn defaults_match_xhttp_defaults() {
        let plan = validate(raw()).unwrap();
        assert_eq!(plan.mode(), XhttpMode::Auto);
        assert_eq!(plan.padding().key(), "x_padding");
        assert_eq!(plan.padding().header(), "X-Padding");
        assert_eq!(plan.padding().placement(), PaddingPlacement::QueryInHeader);
        assert_eq!(plan.padding().method(), PaddingMethod::RepeatX);
        assert_eq!(plan.uplink().http_method(), "POST");
        assert_eq!(plan.uplink().data_placement(), UplinkDataPlacement::Auto);
        assert_eq!(plan.uplink().data_key(), "X-Data");
        assert_eq!(
            plan.metadata().session().placement(),
            MetadataPlacement::Path
        );
        assert_eq!(plan.metadata().session().key(), "");
        assert_eq!(plan.metadata().session_id_table(), None);
    }

    #[test]
    fn parses_full_packet_up_policy_and_fills_placement_keys() {
        let mut input = raw();
        input.host = "example.com".to_owned();
        input.path = "/api".to_owned();
        input.mode = "packet-up".to_owned();
        input.headers = BTreeMap::from([("User-Agent".to_owned(), "test".to_owned())]);
        input.x_padding_bytes = range(100, 1000);
        input.x_padding_obfs_mode = true;
        input.x_padding_placement = "cookie".to_owned();
        input.x_padding_method = "tokenish".to_owned();
        input.uplink_http_method = "get".to_owned();
        input.session_id_placement = "header".to_owned();
        input.session_id_table = "Base62".to_owned();
        input.session_id_length = range(6, 6);
        input.seq_placement = "query".to_owned();
        input.uplink_data_placement = "cookie".to_owned();
        input.uplink_chunk_size = range(1024, 2048);
        input.no_grpc_header = true;
        input.no_sse_header = true;
        input.sc_max_each_post_bytes = range(1_000_000, 1_000_000);
        input.sc_min_posts_interval_ms = range(30, 50);
        input.sc_max_buffered_posts = 8;
        input.sc_stream_up_server_secs = range(20, 30);
        input.server_max_header_bytes = 16_384;
        let plan = validate(input).unwrap();

        assert_eq!(plan.host(), "example.com");
        assert_eq!(plan.path(), "/api");
        assert_eq!(plan.mode(), XhttpMode::PacketUp);
        assert_eq!(
            plan.headers().get("User-Agent").map(String::as_str),
            Some("test")
        );
        assert_eq!(plan.padding().bytes().from(), 100);
        assert!(plan.padding().obfs_mode());
        assert_eq!(plan.padding().placement(), PaddingPlacement::Cookie);
        assert_eq!(plan.uplink().http_method(), "GET");
        assert_eq!(plan.metadata().session().key(), "X-Session");
        assert_eq!(plan.metadata().sequence().key(), "x_seq");
        assert_eq!(plan.metadata().session_id_table().unwrap().len(), 62);
        assert_eq!(plan.uplink().data_key(), "x_data");
        assert_eq!(plan.stream_up().max_buffered_posts(), 8);
        assert_eq!(plan.server_max_header_bytes(), 16_384);
    }

    #[test]
    fn rejects_host_header_and_reports_the_nested_path() {
        let mut input = raw();
        input.headers = BTreeMap::from([("hOsT".to_owned(), "example.com".to_owned())]);
        let error = validate(input).unwrap_err();
        assert_eq!(error.path(), "$.headers.hOsT");
    }

    #[test]
    fn enforces_mode_specific_uplink_controls() {
        let mut placement_input = raw();
        placement_input.mode = "stream-up".to_owned();
        placement_input.uplink_data_placement = "header".to_owned();
        let placement = validate(placement_input).unwrap_err();
        assert_eq!(placement.path(), "$.uplinkDataPlacement");

        let mut method_input = raw();
        method_input.mode = "stream-one".to_owned();
        method_input.uplink_http_method = "GET".to_owned();
        let method = validate(method_input).unwrap_err();
        assert_eq!(method.path(), "$.uplinkHTTPMethod");
    }

    #[test]
    fn validates_padding_and_server_limits() {
        let mut input = raw();
        input.x_padding_bytes = range(0, 10);
        assert_eq!(validate(input).unwrap_err().path(), "$.xPaddingBytes");
        let mut input = raw();
        input.server_max_header_bytes = -1;
        assert_eq!(
            validate(input).unwrap_err().path(),
            "$.serverMaxHeaderBytes"
        );
    }

    #[test]
    fn expands_predefined_tables_and_enforces_identifier_room() {
        let mut input = raw();
        input.session_id_table = "number".to_owned();
        input.session_id_length = range(10, 12);
        let plan = validate(input).unwrap();
        assert_eq!(plan.metadata().session_id_table(), Some("0123456789"));

        let mut small_input = raw();
        small_input.session_id_table = "number".to_owned();
        small_input.session_id_length = range(3, 3);
        let small = validate(small_input).unwrap_err();
        assert_eq!(small.path(), "$.sessionIDTable");

        let mut non_ascii_input = raw();
        non_ascii_input.session_id_table = "ascii-and-\u{4e2d}\u{6587}".to_owned();
        non_ascii_input.session_id_length = range(16, 16);
        let non_ascii = validate(non_ascii_input).unwrap_err();
        assert_eq!(non_ascii.path(), "$.sessionIDTable");
    }

    #[test]
    fn stable_egress_off_matches_omission() {
        let omitted = validate(raw()).unwrap();
        for value in ["", "off"] {
            let mut input = raw();
            input.stable_egress_mode = value.to_owned();
            assert_eq!(validate(input).unwrap(), omitted);
        }
    }

    #[test]
    fn unsupported_stable_egress_modes_fail_closed() {
        for value in ["auto", "require"] {
            let mut input = raw();
            input.stable_egress_mode = value.to_owned();
            let error = validate(input)
                .expect_err("target-external multi-node fields must never be ignored");
            assert_eq!(error.path(), "$.stableEgressMode");
        }
    }

    #[test]
    fn explicit_zero_padding_preserves_the_disabled_policy() {
        let numeric = validate(raw()).unwrap();
        let mut input = raw();
        input.x_padding_bytes = range(0, 0);
        let ranged = validate(input).unwrap();
        assert_eq!(numeric.padding().bytes(), Int32Range::default());
        assert_eq!(ranged.padding().bytes(), Int32Range::default());
    }

    #[test]
    fn huge_session_length_uses_bounded_room_calculation() {
        let mut input = raw();
        input.session_id_table = "number".to_owned();
        input.session_id_length = range(
            u32::try_from(i32::MAX).expect("i32 maximum fits u32"),
            u32::try_from(i32::MAX).expect("i32 maximum fits u32"),
        );
        let plan = validate(input).unwrap();
        assert_eq!(plan.metadata().session_id_length().from(), i32::MAX);
        assert_eq!(plan.metadata().session_id_length().to(), i32::MAX);
    }
}
