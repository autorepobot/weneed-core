// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use serde_json::Value;

use crate::json::{JsonObject, field_path};
use crate::xmux::parse_xmux_object;
use crate::{ConfigError, ConfigErrorKind, Int32Range, XmuxPlan};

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
    xmux: XmuxPlan,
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

    #[must_use]
    pub const fn xmux(&self) -> &XmuxPlan {
        &self.xmux
    }
}

pub(crate) fn parse_xhttp_value(value: Value, path: String) -> Result<XhttpPlan, ConfigError> {
    parse_xhttp_object(JsonObject::from_value(value, path)?)
}

fn parse_xhttp_object(object: JsonObject) -> Result<XhttpPlan, ConfigError> {
    let outer = parse_raw_xhttp(object)?;
    validate_xhttp(apply_extra(outer)?)
}

struct RawXhttp {
    source_path: String,
    mode_path: String,
    host: String,
    path: String,
    mode: String,
    headers: BTreeMap<String, String>,
    x_padding_bytes: Int32Range,
    x_padding_obfs_mode: bool,
    x_padding_key: String,
    x_padding_header: String,
    x_padding_placement: String,
    x_padding_method: String,
    uplink_http_method: String,
    session_id_placement: String,
    session_id_key: String,
    session_id_table: String,
    session_id_length: Int32Range,
    seq_placement: String,
    seq_key: String,
    uplink_data_placement: String,
    uplink_data_key: String,
    uplink_chunk_size: Int32Range,
    no_grpc_header: bool,
    no_sse_header: bool,
    sc_max_each_post_bytes: Int32Range,
    sc_min_posts_interval_ms: Int32Range,
    sc_max_buffered_posts: i64,
    sc_stream_up_server_secs: Int32Range,
    server_max_header_bytes: i32,
    stable_egress_mode: String,
    xmux: XmuxPlan,
    xmux_path: String,
    download_settings: Option<Value>,
    extra: Option<Value>,
}

impl RawXhttp {
    fn empty(path: String) -> Self {
        Self {
            mode_path: field_path(&path, "mode"),
            xmux_path: field_path(&path, "xmux"),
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
            xmux: XmuxPlan::default(),
            download_settings: None,
            extra: None,
        }
    }
}

fn parse_raw_xhttp(mut object: JsonObject) -> Result<RawXhttp, ConfigError> {
    let path = object.path().to_owned();
    let mut raw = RawXhttp::empty(path);

    raw.host = take_string_or_empty(&mut object, "host")?;
    raw.path = take_string_or_empty(&mut object, "path")?;
    raw.mode = take_string_or_empty(&mut object, "mode")?;
    raw.headers = take_headers(&mut object, "headers")?;
    raw.x_padding_bytes = take_range_or_zero(&mut object, "xPaddingBytes")?;
    raw.x_padding_obfs_mode = take_bool_or_false(&mut object, "xPaddingObfsMode")?;
    raw.x_padding_key = take_string_or_empty(&mut object, "xPaddingKey")?;
    raw.x_padding_header = take_string_or_empty(&mut object, "xPaddingHeader")?;
    raw.x_padding_placement = take_string_or_empty(&mut object, "xPaddingPlacement")?;
    raw.x_padding_method = take_string_or_empty(&mut object, "xPaddingMethod")?;
    raw.uplink_http_method = take_string_or_empty(&mut object, "uplinkHTTPMethod")?;
    raw.session_id_placement = take_string_or_empty(&mut object, "sessionIDPlacement")?;
    raw.session_id_key = take_string_or_empty(&mut object, "sessionIDKey")?;
    raw.session_id_table = take_string_or_empty(&mut object, "sessionIDTable")?;
    raw.session_id_length = take_range_or_zero(&mut object, "sessionIDLength")?;
    raw.seq_placement = take_string_or_empty(&mut object, "seqPlacement")?;
    raw.seq_key = take_string_or_empty(&mut object, "seqKey")?;
    raw.uplink_data_placement = take_string_or_empty(&mut object, "uplinkDataPlacement")?;
    raw.uplink_data_key = take_string_or_empty(&mut object, "uplinkDataKey")?;
    raw.uplink_chunk_size = take_range_or_zero(&mut object, "uplinkChunkSize")?;
    raw.no_grpc_header = take_bool_or_false(&mut object, "noGRPCHeader")?;
    raw.no_sse_header = take_bool_or_false(&mut object, "noSSEHeader")?;
    raw.sc_max_each_post_bytes = take_range_or_zero(&mut object, "scMaxEachPostBytes")?;
    raw.sc_min_posts_interval_ms = take_range_or_zero(&mut object, "scMinPostsIntervalMs")?;
    raw.sc_max_buffered_posts = take_i64_or_zero(&mut object, "scMaxBufferedPosts")?;
    raw.sc_stream_up_server_secs = take_range_or_zero(&mut object, "scStreamUpServerSecs")?;
    raw.server_max_header_bytes = take_i32_or_zero(&mut object, "serverMaxHeaderBytes")?;
    raw.stable_egress_mode = take_string_or_empty(&mut object, "stableEgressMode")?;
    raw.xmux = take_xmux_or_default(&mut object, "xmux")?;
    raw.download_settings = take_object_or_null(&mut object, "downloadSettings")?;
    raw.extra = object.take("extra")?;
    object.finish()?;
    Ok(raw)
}

fn apply_extra(mut outer: RawXhttp) -> Result<RawXhttp, ConfigError> {
    let Some(extra) = outer.extra.take() else {
        return Ok(outer);
    };
    let extra_path = field_path(&outer.source_path, "extra");
    let mut effective = match extra {
        Value::Null => RawXhttp::empty(extra_path),
        value @ Value::Object(_) => {
            parse_raw_xhttp(JsonObject::from_value(value, extra_path.clone())?)?
        }
        _ => {
            return Err(ConfigError::new(
                extra_path,
                ConfigErrorKind::WrongType { expected: "object" },
            ));
        }
    };

    effective.host = outer.host;
    effective.path = outer.path;
    effective.mode = outer.mode;
    effective.mode_path = outer.mode_path;
    effective.extra = None;
    Ok(effective)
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
        xmux: raw.xmux,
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
    raw.xmux.validate_at(&raw.xmux_path)?;

    if raw
        .download_settings
        .as_ref()
        .is_some_and(|value| !value.is_null())
    {
        return Err(ConfigError::new(
            field_path(&raw.source_path, "downloadSettings"),
            ConfigErrorKind::UnsupportedField {
                field: "downloadSettings".to_owned(),
            },
        ));
    }
    Ok(())
}

fn take_string_or_empty(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(String::new());
    };
    let path = object.field_path(field);
    match value {
        Value::Null => Ok(String::new()),
        Value::String(value) => Ok(value),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_bool_or_false(object: &mut JsonObject, field: &str) -> Result<bool, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(false);
    };
    let path = object.field_path(field);
    match value {
        Value::Null => Ok(false),
        Value::Bool(value) => Ok(value),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "boolean",
            },
        )),
    }
}

fn take_range_or_zero(object: &mut JsonObject, field: &str) -> Result<Int32Range, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(Int32Range::default());
    };
    Int32Range::parse(&value, &object.field_path(field))
}

fn take_i64_or_zero(object: &mut JsonObject, field: &str) -> Result<i64, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(0);
    };
    let path = object.field_path(field);
    match value {
        Value::Null => Ok(0),
        Value::Number(number) => number.as_i64().ok_or_else(|| {
            ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "i64" })
        }),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "integer",
            },
        )),
    }
}

fn take_i32_or_zero(object: &mut JsonObject, field: &str) -> Result<i32, ConfigError> {
    let value = take_i64_or_zero(object, field)?;
    i32::try_from(value).map_err(|_| {
        ConfigError::new(
            object.field_path(field),
            ConfigErrorKind::IntegerOutOfRange { target: "i32" },
        )
    })
}

fn take_headers(
    object: &mut JsonObject,
    field: &str,
) -> Result<BTreeMap<String, String>, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(BTreeMap::new());
    };
    let path = object.field_path(field);
    let Value::Object(fields) = value else {
        if value.is_null() {
            return Ok(BTreeMap::new());
        }
        return Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "object" },
        ));
    };
    fields
        .into_iter()
        .map(|(name, value)| {
            let value = match value {
                Value::Null => String::new(),
                Value::String(value) => value,
                _ => {
                    return Err(ConfigError::new(
                        field_path(&path, &name),
                        ConfigErrorKind::WrongType { expected: "string" },
                    ));
                }
            };
            Ok((name, value))
        })
        .collect()
}

fn take_xmux_or_default(object: &mut JsonObject, field: &str) -> Result<XmuxPlan, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(XmuxPlan::default());
    };
    if value.is_null() {
        return Ok(XmuxPlan::default());
    }
    let path = object.field_path(field);
    parse_xmux_object(JsonObject::from_value(value, path)?)
}

fn take_object_or_null(object: &mut JsonObject, field: &str) -> Result<Option<Value>, ConfigError> {
    let Some(value) = object.take(field)? else {
        return Ok(None);
    };
    if value.is_null() || value.is_object() {
        Ok(Some(value))
    } else {
        Err(ConfigError::new(
            object.field_path(field),
            ConfigErrorKind::WrongType { expected: "object" },
        ))
    }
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
    use crate::Presence;

    fn parse_xhttp_doc(input: &str) -> Result<XhttpPlan, ConfigError> {
        let value: Value = serde_json::from_str(input).unwrap();
        parse_xhttp_value(value, "$".to_owned())
    }

    #[test]
    fn defaults_match_xhttp_defaults() {
        let plan = parse_xhttp_doc("{}").unwrap();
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
        assert_eq!(plan.xmux().max_concurrency(), &Presence::Omitted);
    }

    #[test]
    fn parses_full_packet_up_policy_and_fills_placement_keys() {
        let plan = parse_xhttp_doc(
            r#"{
                "host": "example.com",
                "path": "/api",
                "mode": "packet-up",
                "headers": {"User-Agent": "test"},
                "xPaddingBytes": "100-1000",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "cookie",
                "xPaddingMethod": "tokenish",
                "uplinkHTTPMethod": "get",
                "sessionIDPlacement": "header",
                "sessionIDTable": "Base62",
                "sessionIDLength": 6,
                "seqPlacement": "query",
                "uplinkDataPlacement": "cookie",
                "uplinkChunkSize": "1024-2048",
                "noGRPCHeader": true,
                "noSSEHeader": true,
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": "30-50",
                "scMaxBufferedPosts": 8,
                "scStreamUpServerSecs": "20-30",
                "serverMaxHeaderBytes": 16384,
                "xmux": {"maxConcurrency": "16-32"}
            }"#,
        )
        .unwrap();

        assert_eq!(plan.host(), "example.com");
        assert_eq!(plan.path(), "/api");
        assert_eq!(plan.mode(), XhttpMode::PacketUp);
        assert_eq!(plan.padding().bytes().from(), 100);
        assert!(plan.padding().obfs_mode());
        assert_eq!(plan.padding().placement(), PaddingPlacement::Cookie);
        assert_eq!(plan.uplink().http_method(), "GET");
        assert_eq!(plan.metadata().session().key(), "X-Session");
        assert_eq!(plan.metadata().sequence().key(), "x_seq");
        assert_eq!(plan.metadata().session_id_table().unwrap().len(), 62);
        assert_eq!(plan.uplink().data_key(), "x_data");
        assert_eq!(plan.stream_up().max_buffered_posts(), 8);
        assert_eq!(plan.server_max_header_bytes(), 16384);
        assert_eq!(
            plan.xmux().max_concurrency(),
            &Presence::Present(Int32Range::parse(&Value::String("16-32".into()), "$x").unwrap())
        );
    }

    #[test]
    fn extra_shadows_outer_policy_but_outer_endpoint_and_mode_win() {
        let plan = parse_xhttp_doc(
            r#"{
                "host": "outer.example",
                "path": "/outer",
                "mode": "packet-up",
                "headers": {"Host": "shadowed.example"},
                "xmux": {"maxConcurrency": 16, "maxConnections": 6},
                "downloadSettings": {},
                "extra": {
                    "host": "inner.example",
                    "path": "/inner",
                    "mode": "stream-one",
                    "headers": {"X-Test": "inner"},
                    "xmux": {"maxConcurrency": "16-32"},
                    "extra": 17
                }
            }"#,
        )
        .unwrap();

        assert_eq!(plan.host(), "outer.example");
        assert_eq!(plan.path(), "/outer");
        assert_eq!(plan.mode(), XhttpMode::PacketUp);
        assert_eq!(
            plan.headers().get("X-Test").map(String::as_str),
            Some("inner")
        );
        assert_eq!(plan.xmux().max_connections(), &Presence::Omitted);
    }

    #[test]
    fn null_extra_resets_everything_except_outer_endpoint_and_mode() {
        let plan = parse_xhttp_doc(
            r#"{
                "host": "outer.example",
                "path": "/outer",
                "mode": "stream-up",
                "headers": {"X-Ignored": "yes"},
                "extra": null
            }"#,
        )
        .unwrap();
        assert_eq!(plan.host(), "outer.example");
        assert_eq!(plan.path(), "/outer");
        assert_eq!(plan.mode(), XhttpMode::StreamUp);
        assert!(plan.headers().is_empty());
    }

    #[test]
    fn rejects_effective_download_settings_but_not_shadowed_outer_settings() {
        let error = parse_xhttp_doc(r#"{"downloadSettings": {}}"#).unwrap_err();
        assert_eq!(error.path(), "$.downloadSettings");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::UnsupportedField { field } if field == "downloadSettings"
        ));

        parse_xhttp_doc(r#"{"downloadSettings": {}, "extra": {}}"#).unwrap();
    }

    #[test]
    fn rejects_host_header_and_reports_the_nested_path() {
        let error = parse_xhttp_doc(r#"{"headers": {"hOsT": "example.com"}}"#).unwrap_err();
        assert_eq!(error.path(), "$.headers.hOsT");
    }

    #[test]
    fn enforces_mode_specific_uplink_controls() {
        let placement =
            parse_xhttp_doc(r#"{"mode": "stream-up", "uplinkDataPlacement": "header"}"#)
                .unwrap_err();
        assert_eq!(placement.path(), "$.uplinkDataPlacement");

        let method =
            parse_xhttp_doc(r#"{"mode": "stream-one", "uplinkHTTPMethod": "GET"}"#).unwrap_err();
        assert_eq!(method.path(), "$.uplinkHTTPMethod");
    }

    #[test]
    fn validates_padding_and_server_limits() {
        for source in [r#"{"xPaddingBytes": "0-10"}"#, r#"{"xPaddingBytes": -1}"#] {
            assert_eq!(
                parse_xhttp_doc(source).unwrap_err().path(),
                "$.xPaddingBytes"
            );
        }
        assert_eq!(
            parse_xhttp_doc(r#"{"serverMaxHeaderBytes": -1}"#)
                .unwrap_err()
                .path(),
            "$.serverMaxHeaderBytes"
        );
    }

    #[test]
    fn expands_predefined_tables_and_enforces_identifier_room() {
        let plan = parse_xhttp_doc(r#"{"sessionIDTable": "number", "sessionIDLength": "10-12"}"#)
            .unwrap();
        assert_eq!(plan.metadata().session_id_table(), Some("0123456789"));

        let small =
            parse_xhttp_doc(r#"{"sessionIDTable": "number", "sessionIDLength": 3}"#).unwrap_err();
        assert_eq!(small.path(), "$.sessionIDTable");

        let non_ascii =
            parse_xhttp_doc(r#"{"sessionIDTable": "ascii-and-中文", "sessionIDLength": 16}"#)
                .unwrap_err();
        assert_eq!(non_ascii.path(), "$.sessionIDTable");
    }

    #[test]
    fn nested_xmux_dual_positive_controls_survive_extra() {
        let plan =
            parse_xhttp_doc(r#"{"extra": {"xmux": {"maxConcurrency": 16, "maxConnections": 6}}}"#)
                .unwrap();
        assert!(
            matches!(plan.xmux().max_concurrency(), crate::Presence::Present(range) if range.from() == 16)
        );
        assert!(
            matches!(plan.xmux().max_connections(), crate::Presence::Present(range) if range.from() == 6)
        );
    }

    #[test]
    fn nulls_follow_go_zero_value_behavior() {
        let plan = parse_xhttp_doc(
            r#"{
                "host": null,
                "headers": null,
                "xPaddingBytes": null,
                "xPaddingObfsMode": null,
                "serverMaxHeaderBytes": null,
                "xmux": null,
                "downloadSettings": null
            }"#,
        )
        .unwrap();
        assert_eq!(plan.host(), "");
        assert!(plan.headers().is_empty());
        assert_eq!(plan.padding().bytes(), Int32Range::default());
        assert!(!plan.padding().obfs_mode());
        assert_eq!(plan.server_max_header_bytes(), 0);
    }

    #[test]
    fn rejects_unknown_and_case_colliding_top_level_fields() {
        let unknown = parse_xhttp_doc(r#"{"unexpected": "secret"}"#).unwrap_err();
        assert_eq!(unknown.path(), "$.unexpected");
        assert!(matches!(
            unknown.kind(),
            ConfigErrorKind::UnsupportedField { field } if field == "unexpected"
        ));

        let collision = parse_xhttp_doc(r#"{"mode": "auto", "MoDe": "packet-up"}"#).unwrap_err();
        assert_eq!(collision.path(), "$");
        assert!(matches!(
            collision.kind(),
            ConfigErrorKind::AmbiguousField { canonical, aliases }
                if canonical == "mode"
                    && aliases == &vec!["MoDe".to_owned(), "mode".to_owned()]
        ));
    }

    #[test]
    fn rejects_non_object_extra_at_its_exact_path() {
        let error = parse_xhttp_doc(r#"{"extra": 17}"#).unwrap_err();
        assert_eq!(error.path(), "$.extra");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::WrongType { expected: "object" }
        ));
    }

    #[test]
    fn stable_egress_off_matches_omission() {
        let omitted = parse_xhttp_doc("{}").unwrap();
        for source in [
            r#"{"stableEgressMode":null}"#,
            r#"{"stableEgressMode":""}"#,
            r#"{"stableEgressMode":"off"}"#,
            r#"{"extra":{"stableEgressMode":"off"}}"#,
        ] {
            assert_eq!(parse_xhttp_doc(source).unwrap(), omitted);
        }
    }

    #[test]
    fn owner_and_active_stable_egress_fields_fail_closed() {
        for (source, path) in [
            (
                r#"{"sessionOwnerRoute":{"namespace":"n","routeId":"r"}}"#,
                "$.sessionOwnerRoute",
            ),
            (r#"{"stableEgressMode":"auto"}"#, "$.stableEgressMode"),
            (
                r#"{"extra":{"stableEgressMode":"require"}}"#,
                "$.extra.stableEgressMode",
            ),
        ] {
            let error = parse_xhttp_doc(source)
                .expect_err("target-external multi-node fields must never be ignored");
            assert_eq!(error.path(), path);
        }
    }

    #[test]
    fn explicit_zero_padding_preserves_the_disabled_policy() {
        let numeric = parse_xhttp_doc(r#"{"xPaddingBytes": 0}"#).unwrap();
        let range = parse_xhttp_doc(r#"{"xPaddingBytes": "0-0"}"#).unwrap();
        assert_eq!(numeric.padding().bytes(), Int32Range::default());
        assert_eq!(range.padding().bytes(), Int32Range::default());
    }

    #[test]
    fn huge_session_length_uses_bounded_room_calculation() {
        let plan =
            parse_xhttp_doc(r#"{"sessionIDTable": "number", "sessionIDLength": 2147483647}"#)
                .unwrap();
        assert_eq!(plan.metadata().session_id_length().from(), i32::MAX);
        assert_eq!(plan.metadata().session_id_length().to(), i32::MAX);
    }
}
