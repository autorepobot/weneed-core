// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_config_adapter::{
    Int32Range, MetadataPlacement, NativeXhttpHeaderLimits, PaddingMethod, PaddingPlacement,
    UplinkDataPlacement, XhttpMode, XhttpPlan,
};

use crate::xhttp_h2_request_envelope::system_tokenish_padding;
use crate::xhttp_packet_materialize::{PacketRequestParts, materialize_packet_request};

const DEFAULT_PADDING_FROM: i32 = 100;
const DEFAULT_PADDING_TO: i32 = 1_000;
const DEFAULT_POST_BYTES: i32 = 1_000_000;
const DEFAULT_COOKIE_CHUNK_FROM: i32 = 2 * 1_024;
const DEFAULT_COOKIE_CHUNK_TO: i32 = 3 * 1_024;
const DEFAULT_HEADER_CHUNK_FROM: i32 = 3_000;
const DEFAULT_HEADER_CHUNK_TO: i32 = 4_000;
const MIN_CONFIGURED_CHUNK_BYTES: i32 = 64;
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// HTTP scheme resolved by the transport-security layer before request planning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketHttpScheme {
    Http,
    Https,
    /// HTTP/3 physical transport. The request URI keeps the `https` scheme on
    /// the wire; this variant only records that the
    /// concrete parent adapter must be an H3 (QUIC) sink rather than an H1/H2
    /// TCP sink. It changes nothing for existing `Http`/`Https` behavior.
    H3,
}

impl PacketHttpScheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https | Self::H3 => "https",
        }
    }
}

/// Resolved HTTP endpoint. The concrete parent adapter remains responsible for
/// connecting the selected destination and preserving Host/SNI semantics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketHttpEndpoint {
    scheme: PacketHttpScheme,
    authority: String,
}

impl PacketHttpEndpoint {
    /// Constructs a resolved endpoint.
    ///
    /// # Errors
    ///
    /// Rejects an empty authority or bytes that cannot be part of an HTTP
    /// authority. Detailed URI parsing remains the concrete HTTP adapter's job.
    pub fn new(
        scheme: PacketHttpScheme,
        authority: impl Into<String>,
    ) -> Result<Self, PacketRequestBuildError> {
        let authority = authority.into();
        if authority.is_empty()
            || authority
                .bytes()
                .any(|byte| byte <= b' ' || matches!(byte, b'/' | b'?' | b'#'))
        {
            return Err(PacketRequestBuildError::InvalidAuthority);
        }
        Ok(Self { scheme, authority })
    }

    #[must_use]
    pub const fn scheme(&self) -> PacketHttpScheme {
        self.scheme
    }

    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

/// One validated, already-resolved HTTP header field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketHeader {
    name: String,
    value: Vec<u8>,
}

impl PacketHeader {
    /// Constructs a header field without depending on a concrete HTTP crate.
    ///
    /// # Errors
    ///
    /// Rejects invalid RFC token names and field values containing control
    /// bytes other than horizontal tab. This mirrors Go's HTTP wire check so a
    /// later adapter cannot discover a local header error after parent acquire.
    pub fn new(
        name: impl Into<String>,
        value: impl Into<Vec<u8>>,
    ) -> Result<Self, PacketRequestBuildError> {
        let name = name.into();
        let value = value.into();
        if !valid_token(&name) || name.starts_with(':') {
            return Err(PacketRequestBuildError::InvalidHeaderName);
        }
        if !valid_header_value(&value) {
            return Err(PacketRequestBuildError::InvalidHeaderValue);
        }
        Ok(Self { name, value })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Fetch headers resolved exactly once for all retries of one packet.
///
/// Xray's `User-Agent: chrome`-style aliases and default browser profile must
/// be expanded before constructing this value. Keeping that resolution outside
/// the HTTP adapter prevents retries from changing time- or entropy-derived
/// browser fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedPacketFetchHeaders {
    fields: Vec<PacketHeader>,
}

impl ResolvedPacketFetchHeaders {
    /// Validates a resolved fetch-header set.
    ///
    /// # Errors
    ///
    /// Rejects a Host field because authority ownership belongs to the endpoint.
    pub fn new(fields: Vec<PacketHeader>) -> Result<Self, PacketRequestBuildError> {
        if fields
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case("host"))
        {
            return Err(PacketRequestBuildError::HostHeaderNotAllowed);
        }
        Ok(Self { fields })
    }

    #[must_use]
    pub fn fields(&self) -> &[PacketHeader] {
        &self.fields
    }
}

/// Evidence that the caller deliberately selected packet-up semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpSelection {
    Explicit,
    ResolvedAuto,
}

/// Random choices needed while freezing one packet request.
///
/// Implementations must sample inclusively and generate tokenish padding whose
/// HPACK/QPACK Huffman length satisfies the requested target. The planner checks
/// returned ranges and basic wire safety, but intentionally does not own an
/// HPACK implementation.
pub trait PacketRequestRandom {
    /// # Errors
    ///
    /// Returns an entropy error when no unbiased sample can be produced.
    fn sample_inclusive(&mut self, from: i32, to: i32) -> Result<i32, PacketRequestRandomError>;

    /// # Errors
    ///
    /// Returns an entropy error when compatible tokenish padding cannot be made.
    fn tokenish_padding(
        &mut self,
        target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError>;
}

impl<R> PacketRequestRandom for &mut R
where
    R: PacketRequestRandom + ?Sized,
{
    fn sample_inclusive(&mut self, from: i32, to: i32) -> Result<i32, PacketRequestRandomError> {
        (**self).sample_inclusive(from, to)
    }

    fn tokenish_padding(
        &mut self,
        target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        (**self).tokenish_padding(target_huffman_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketRequestRandomError {
    Unavailable,
}

impl fmt::Display for PacketRequestRandomError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("packet request entropy is unavailable")
    }
}

impl Error for PacketRequestRandomError {}

/// Operating-system entropy for production XHTTP request planning.
#[derive(Clone, Debug)]
pub struct SystemPacketRequestRandom {
    random: SystemRandom,
}

impl SystemPacketRequestRandom {
    #[must_use]
    pub fn new() -> Self {
        Self {
            random: SystemRandom::new(),
        }
    }
}

impl Default for SystemPacketRequestRandom {
    fn default() -> Self {
        Self::new()
    }
}

/// # Errors
///
/// Returns `PacketRequestRandomError` if validation, state transition, or transport execution fails.
pub fn sample_post_interval(
    interval: Int32Range,
    random: &mut SystemPacketRequestRandom,
) -> Result<Duration, PacketRequestRandomError> {
    let millis = random.sample_inclusive(interval.from(), interval.to())?;
    Ok(Duration::from_millis(u64::try_from(millis).unwrap_or_default()))
}

impl PacketRequestRandom for SystemPacketRequestRandom {
    fn sample_inclusive(&mut self, from: i32, to: i32) -> Result<i32, PacketRequestRandomError> {
        if from > to {
            return Err(PacketRequestRandomError::Unavailable);
        }
        if from == to {
            return Ok(from);
        }

        let width = u64::try_from(i64::from(to) - i64::from(from) + 1)
            .map_err(|_| PacketRequestRandomError::Unavailable)?;
        let sample_space = u64::from(u32::MAX) + 1;
        let rejected_prefix = sample_space % width;
        loop {
            let mut bytes = [0_u8; 4];
            self.random
                .fill(&mut bytes)
                .map_err(|_| PacketRequestRandomError::Unavailable)?;
            let sample = u64::from(u32::from_ne_bytes(bytes));
            if sample < rejected_prefix {
                continue;
            }
            let offset =
                i64::try_from(sample % width).map_err(|_| PacketRequestRandomError::Unavailable)?;
            return i32::try_from(i64::from(from) + offset)
                .map_err(|_| PacketRequestRandomError::Unavailable);
        }
    }

    fn tokenish_padding(
        &mut self,
        target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        system_tokenish_padding(target_huffman_bytes)
            .map_err(|_| PacketRequestRandomError::Unavailable)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketRequestBuildError {
    UnsupportedMode,
    InvalidAuthority,
    InvalidMethod,
    InvalidHeaderName,
    InvalidHeaderValue,
    HostHeaderNotAllowed,
    EmptySession,
    InvalidMetadataValue,
    InvalidPlacementKey,
    Random(PacketRequestRandomError),
    RandomSampleOutOfRange,
    InvalidTokenishPadding,
    InvalidRequestPlan,
    LengthOverflow,
    AllocationFailed,
    AttemptMismatch,
}

impl fmt::Display for PacketRequestBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedMode => "XHTTP mode is not selected as packet-up",
            Self::InvalidAuthority => "invalid packet HTTP authority",
            Self::InvalidMethod => "invalid packet HTTP method",
            Self::InvalidHeaderName => "invalid packet HTTP header name",
            Self::InvalidHeaderValue => "invalid packet HTTP header value",
            Self::HostHeaderNotAllowed => "Host must be owned by the packet HTTP endpoint",
            Self::EmptySession => "packet-up requires a non-empty session identifier",
            Self::InvalidMetadataValue => "metadata value is unsafe for its configured placement",
            Self::InvalidPlacementKey => "invalid key for the configured packet placement",
            Self::Random(_) => "packet request random generation failed",
            Self::RandomSampleOutOfRange => "packet request random sample was outside its range",
            Self::InvalidTokenishPadding => "tokenish padding generator returned an invalid value",
            Self::InvalidRequestPlan => "frozen packet request plan is internally inconsistent",
            Self::LengthOverflow => "packet request length overflow",
            Self::AllocationFailed => "packet request allocation failed",
            Self::AttemptMismatch => "packet retry no longer matches its immutable request plan",
        };
        formatter.write_str(message)
    }
}

impl Error for PacketRequestBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Random(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PacketRequestRandomError> for PacketRequestBuildError {
    fn from(error: PacketRequestRandomError) -> Self {
        Self::Random(error)
    }
}

/// Packet payload placement frozen for one operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketPayloadMutation {
    Body,
    HeaderChunks {
        key_prefix: String,
        encoded_chunk_sizes: Vec<usize>,
    },
    CookieChunks {
        key_prefix: String,
        encoded_chunk_sizes: Vec<usize>,
    },
}

/// One padding mutation. Query-in-header intentionally carries a semantic
/// absolute-URL instruction so the eventual HTTP URI codec owns escaping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketPaddingMutation {
    placement: PaddingPlacement,
    key: String,
    header: String,
    value: String,
}

impl PacketPaddingMutation {
    #[must_use]
    pub const fn placement(&self) -> PaddingPlacement {
        self.placement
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
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One session or sequence placement mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketMetadataMutation {
    placement: MetadataPlacement,
    key: String,
    value: String,
}

impl PacketMetadataMutation {
    #[must_use]
    pub const fn placement(&self) -> MetadataPlacement {
        self.placement
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Ordered mutation sequence matching XHTTP packet request construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketRequestMutation {
    Payload(PacketPayloadMutation),
    Padding(PacketPaddingMutation),
    Session(PacketMetadataMutation),
    Sequence(PacketMetadataMutation),
}

#[derive(Clone, Debug)]
struct PaddingPolicy {
    range: EffectiveRange,
    native: bool,
    placement: PaddingPlacement,
    key: String,
    header: String,
    method: PaddingMethod,
}

#[derive(Clone, Debug)]
struct MetadataPolicy {
    session_placement: MetadataPlacement,
    session_key: String,
    sequence_placement: MetadataPlacement,
    sequence_key: String,
}

#[derive(Clone, Debug)]
struct SessionIdPolicy {
    table: Option<Arc<str>>,
    length: EffectiveRange,
    native: bool,
}

#[derive(Clone, Debug)]
struct PayloadPolicy {
    placement: UplinkDataPlacement,
    key: String,
    chunk_range: EffectiveRange,
    native: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct PacketRequestStatic {
    endpoint: PacketHttpEndpoint,
    method: String,
    base_path: String,
    base_query: String,
    headers: Vec<PacketHeader>,
}

/// One official streaming request shape selected before any HTTP parent is
/// acquired. `Auto` resolves to `stream-one` for the Reality-only endpoint
/// composed for the XHTTP packet-up client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpStreamRequestKind {
    StreamOneUpload,
    StreamUpUpload,
    StreamDown,
    PacketDown,
}

impl XhttpStreamRequestKind {
    const fn has_upload_body(self) -> bool {
        matches!(self, Self::StreamOneUpload | Self::StreamUpUpload)
    }

    const fn requires_session(self) -> bool {
        !matches!(self, Self::StreamOneUpload)
    }
}

/// Session-stable request policy for official streaming upload/downlink
/// requests. Packet payload and sequence mutation remain owned by
/// [`PacketRequestTemplate`].
#[derive(Clone, Debug)]
pub struct XhttpStreamRequestTemplate {
    request: Arc<PacketRequestStatic>,
    padding: PaddingPolicy,
    metadata: MetadataPolicy,
    session_id: SessionIdPolicy,
    kind: XhttpStreamRequestKind,
    grpc_content_type: bool,
    header_limits: Option<NativeXhttpHeaderLimits>,
}

impl XhttpStreamRequestTemplate {
    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn from_xhttp(
        plan: &XhttpPlan,
        kind: XhttpStreamRequestKind,
        endpoint: PacketHttpEndpoint,
        headers: ResolvedPacketFetchHeaders,
    ) -> Result<Self, PacketRequestBuildError> {
        let valid_mode = matches!(
            (plan.mode(), kind),
            (
                XhttpMode::Auto | XhttpMode::StreamOne,
                XhttpStreamRequestKind::StreamOneUpload
            ) | (
                XhttpMode::StreamUp,
                XhttpStreamRequestKind::StreamUpUpload | XhttpStreamRequestKind::StreamDown,
            ) | (
                XhttpMode::Auto | XhttpMode::PacketUp,
                XhttpStreamRequestKind::PacketDown
            )
        );
        if !valid_mode {
            return Err(PacketRequestBuildError::UnsupportedMode);
        }

        let method = if kind.has_upload_body() {
            plan.uplink().http_method().to_owned()
        } else {
            "GET".to_owned()
        };
        if !valid_token(&method) {
            return Err(PacketRequestBuildError::InvalidMethod);
        }
        let (base_path, base_query) = normalize_path_query(plan.path());
        let native = plan.native().is_some();
        let padding = effective_padding_policy(plan, native);
        validate_padding_policy(&padding)?;
        let metadata = MetadataPolicy {
            session_placement: plan.metadata().session().placement(),
            session_key: plan.metadata().session().key().to_owned(),
            sequence_placement: plan.metadata().sequence().placement(),
            sequence_key: plan.metadata().sequence().key().to_owned(),
        };
        validate_placement_key(metadata.session_placement, &metadata.session_key)?;
        let session_id = SessionIdPolicy {
            table: plan.metadata().session_id_table().map(Arc::from),
            length: EffectiveRange::from_configured(plan.metadata().session_id_length()),
            native,
        };

        Ok(Self {
            request: Arc::new(PacketRequestStatic {
                endpoint,
                method,
                base_path,
                base_query,
                headers: headers.fields,
            }),
            padding,
            metadata,
            session_id,
            kind,
            grpc_content_type: kind.has_upload_body() && !plan.no_grpc_header(),
            header_limits: plan.outbound_header_limits(),
        })
    }

    #[must_use]
    pub fn header_limits(&self) -> Option<NativeXhttpHeaderLimits> {
        self.header_limits
    }

    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn generate_session_id<R: PacketRequestRandom>(
        &self,
        random: &mut R,
    ) -> Result<String, PacketRequestBuildError> {
        let session_id = match self.session_id.table.as_deref() {
            Some(table) => generate_table_session_id(
                table,
                self.session_id.length,
                self.session_id.native,
                random,
            )?,
            None => generate_uuid_v4(random)?,
        };
        validate_metadata_value(
            self.metadata.session_placement,
            &session_id,
            PacketRequestBuildError::EmptySession,
        )?;
        Ok(session_id)
    }

    /// # Errors
    ///
    /// Returns `PacketRequestBuildError` if validation, state transition, or transport execution fails.
    pub fn freeze<R: PacketRequestRandom>(
        &self,
        session_id: &str,
        random: &mut R,
    ) -> Result<XhttpStreamRequestPlan, PacketRequestBuildError> {
        let session = if self.kind.requires_session() {
            validate_metadata_value(
                self.metadata.session_placement,
                session_id,
                PacketRequestBuildError::EmptySession,
            )?;
            Some(PacketMetadataMutation {
                placement: self.metadata.session_placement,
                key: self.metadata.session_key.clone(),
                value: session_id.to_owned(),
            })
        } else {
            if !session_id.is_empty() {
                return Err(PacketRequestBuildError::InvalidMetadataValue);
            }
            None
        };
        Ok(XhttpStreamRequestPlan {
            request: Arc::clone(&self.request),
            padding: freeze_padding(&self.padding, random)?,
            session,
            grpc_content_type: self.grpc_content_type,
        })
    }
}

/// Immutable request mutations for one streaming HTTP request.
#[derive(Clone, Debug)]
pub struct XhttpStreamRequestPlan {
    request: Arc<PacketRequestStatic>,
    padding: PacketPaddingMutation,
    session: Option<PacketMetadataMutation>,
    grpc_content_type: bool,
}

impl XhttpStreamRequestPlan {
    #[must_use]
    pub fn endpoint(&self) -> &PacketHttpEndpoint {
        &self.request.endpoint
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.request.method
    }

    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.request.base_path
    }

    #[must_use]
    pub fn base_query(&self) -> &str {
        &self.request.base_query
    }

    #[must_use]
    pub fn headers(&self) -> &[PacketHeader] {
        &self.request.headers
    }

    #[must_use]
    pub const fn padding(&self) -> &PacketPaddingMutation {
        &self.padding
    }

    #[must_use]
    pub const fn session(&self) -> Option<&PacketMetadataMutation> {
        self.session.as_ref()
    }

    #[must_use]
    pub const fn grpc_content_type(&self) -> bool {
        self.grpc_content_type
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EffectiveRange {
    from: i32,
    to: i32,
}

impl EffectiveRange {
    const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    const fn from_configured(range: Int32Range) -> Self {
        Self::new(range.from(), range.to())
    }
}

/// Session-stable packet request template derived from validated XHTTP config.
#[derive(Clone, Debug)]
pub struct PacketRequestTemplate {
    request: Arc<PacketRequestStatic>,
    padding: PaddingPolicy,
    metadata: MetadataPolicy,
    session_id: SessionIdPolicy,
    payload: PayloadPolicy,
    header_limits: Option<NativeXhttpHeaderLimits>,
}

impl PacketRequestTemplate {
    /// Builds the packet-up template after effective-mode and fetch-header
    /// resolution.
    ///
    /// # Errors
    ///
    /// Rejects an inconsistent effective mode or placement keys that could not
    /// be represented by a later HTTP adapter.
    pub fn from_xhttp(
        plan: &XhttpPlan,
        selection: PacketUpSelection,
        endpoint: PacketHttpEndpoint,
        headers: ResolvedPacketFetchHeaders,
    ) -> Result<Self, PacketRequestBuildError> {
        match (plan.mode(), selection) {
            (XhttpMode::PacketUp, PacketUpSelection::Explicit)
            | (XhttpMode::Auto, PacketUpSelection::ResolvedAuto) => {}
            _ => return Err(PacketRequestBuildError::UnsupportedMode),
        }

        let method = plan.uplink().http_method().to_owned();
        if !valid_token(&method) {
            return Err(PacketRequestBuildError::InvalidMethod);
        }

        let (base_path, base_query) = normalize_path_query(plan.path());
        let native = plan.native().is_some();
        let padding = effective_padding_policy(plan, native);
        validate_padding_policy(&padding)?;

        let metadata = MetadataPolicy {
            session_placement: plan.metadata().session().placement(),
            session_key: plan.metadata().session().key().to_owned(),
            sequence_placement: plan.metadata().sequence().placement(),
            sequence_key: plan.metadata().sequence().key().to_owned(),
        };
        validate_placement_key(metadata.session_placement, &metadata.session_key)?;
        validate_placement_key(metadata.sequence_placement, &metadata.sequence_key)?;
        let session_id = SessionIdPolicy {
            table: plan.metadata().session_id_table().map(Arc::from),
            length: EffectiveRange::from_configured(plan.metadata().session_id_length()),
            native,
        };

        let payload = PayloadPolicy {
            placement: effective_payload_placement(plan.uplink().data_placement()),
            key: plan.uplink().data_key().to_owned(),
            chunk_range: effective_chunk_range(plan),
            native,
        };
        validate_payload_policy(&payload)?;

        Ok(Self {
            request: Arc::new(PacketRequestStatic {
                endpoint,
                method,
                base_path,
                base_query,
                headers: headers.fields,
            }),
            padding,
            metadata,
            session_id,
            payload,
            header_limits: plan.outbound_header_limits(),
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &PacketHttpEndpoint {
        &self.request.endpoint
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.request.method
    }

    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.request.base_path
    }

    #[must_use]
    pub fn base_query(&self) -> &str {
        &self.request.base_query
    }

    #[must_use]
    pub fn headers(&self) -> &[PacketHeader] {
        &self.request.headers
    }

    #[must_use]
    pub fn carries_payload_in_headers(&self) -> bool {
        matches!(self.payload.placement, UplinkDataPlacement::Header | UplinkDataPlacement::Cookie)
    }

    #[must_use]
    pub fn header_limits(&self) -> Option<NativeXhttpHeaderLimits> {
        self.header_limits
    }

    /// Generates one logical-session identifier with XHTTP-compatible policy.
    ///
    /// A configured table samples the half-open range (`[from, to)` unless fixed) and
    /// then one table byte per character. Without a table, `sessionIDLength` is
    /// ignored and a lowercase RFC 4122 UUID v4 is generated, matching official
    /// XHTTP.
    ///
    /// # Errors
    ///
    /// Returns an entropy, allocation, range, or placement validation error.
    pub fn generate_session_id<R: PacketRequestRandom>(
        &self,
        random: &mut R,
    ) -> Result<String, PacketRequestBuildError> {
        let session_id = match self.session_id.table.as_deref() {
            Some(table) => generate_table_session_id(
                table,
                self.session_id.length,
                self.session_id.native,
                random,
            )?,
            None => generate_uuid_v4(random)?,
        };
        self.validate_session_id(&session_id)?;
        Ok(session_id)
    }

    /// Validates an externally restored identifier against the frozen metadata
    /// placement without regenerating it.
    ///
    /// # Errors
    ///
    /// Rejects an empty identifier or bytes unsafe for the configured place.
    pub fn validate_session_id(&self, session_id: &str) -> Result<(), PacketRequestBuildError> {
        validate_metadata_value(
            self.metadata.session_placement,
            session_id,
            PacketRequestBuildError::EmptySession,
        )
    }

    /// Freeze metadata, padding, and field placement for this logical POST.
    ///
    /// # Errors
    ///
    /// Rejects invalid metadata, sequence exhaustion, and entropy or size errors.
    pub fn freeze_native_layout<R: PacketRequestRandom>(
        &self,
        session_id: &str,
        sequence: u64,
        payload_capacity: usize,
        random: &mut R,
    ) -> Result<NativePacketLayout, PacketRequestBuildError> {
        if sequence == u64::MAX {
            return Err(PacketRequestBuildError::InvalidRequestPlan);
        }
        let mutations =
            self.freeze_mutations(session_id, sequence.to_string(), payload_capacity, random)?;
        Ok(NativePacketLayout {
            request: Arc::clone(&self.request),
            mutations,
            payload_len: payload_capacity,
        })
    }

    fn freeze_mutations<R: PacketRequestRandom>(
        &self,
        session_id: &str,
        sequence: String,
        payload_len: usize,
        random: &mut R,
    ) -> Result<[PacketRequestMutation; 4], PacketRequestBuildError> {
        self.validate_session_id(session_id)?;
        validate_metadata_value(
            self.metadata.sequence_placement,
            &sequence,
            PacketRequestBuildError::InvalidMetadataValue,
        )?;

        let payload = freeze_payload(&self.payload, payload_len, random)?;
        let padding = freeze_padding(&self.padding, random)?;
        let session = PacketMetadataMutation {
            placement: self.metadata.session_placement,
            key: self.metadata.session_key.clone(),
            value: session_id.to_owned(),
        };
        let sequence_mutation = PacketMetadataMutation {
            placement: self.metadata.sequence_placement,
            key: self.metadata.sequence_key.clone(),
            value: sequence,
        };

        Ok([
            PacketRequestMutation::Payload(payload),
            PacketRequestMutation::Padding(padding),
            PacketRequestMutation::Session(session),
            PacketRequestMutation::Sequence(sequence_mutation),
        ])
    }
}

/// The request fields and capacity selected for a single packet-up POST.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePacketLayout {
    request: Arc<PacketRequestStatic>,
    mutations: [PacketRequestMutation; 4],
    payload_len: usize,
}

impl NativePacketLayout {
    /// Shrink only the payload. Every candidate uses the same frozen request
    /// metadata, padding and fragment samples as the selected packet.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn fit<T>(
        &self,
        data: &[u8],
        encode: impl Fn(usize, &PacketRequestParts) -> std::io::Result<Option<T>>,
    ) -> std::io::Result<(usize, T)> {
        let prepare = |length: usize| {
            let prefix = data.get(..length).unwrap_or(data);
            let parts = self
                .materialize_payload_prefix(prefix)
                .map_err(std::io::Error::other)?;
            encode(length, &parts)
        };
        if let Some(request) = prepare(data.len())? {
            return Ok((data.len(), request));
        }
        let mut min = 1;
        let mut max = data.len().saturating_sub(1);
        let mut best = None;
        while min <= max {
            let length = min + (max - min) / 2;
            if let Some(request) = prepare(length)? {
                best = Some((length, request));
                min = length + 1;
            } else {
                max = length - 1;
            }
        }
        best.ok_or_else(|| std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "XHTTP maxHeaderBytes or the peer header limit leaves no room for a packet",
        ))
    }

    /// Materialize a shorter prefix while keeping the frozen metadata, padding,
    /// and sampled fragment lengths. No upstream operation is bound by this check.
    fn materialize_payload_prefix(
        &self,
        data: &[u8],
    ) -> Result<PacketRequestParts, PacketRequestBuildError> {
        if data.len() > self.payload_len {
            return Err(PacketRequestBuildError::AttemptMismatch);
        }
        let mut layout = self.clone();
        layout.payload_len = data.len();
        if let PacketRequestMutation::Payload(
            PacketPayloadMutation::HeaderChunks { encoded_chunk_sizes, .. }
            | PacketPayloadMutation::CookieChunks { encoded_chunk_sizes, .. },
        ) = &mut layout.mutations[0]
        {
            let mut remaining = raw_base64_url_len(data.len())?;
            encoded_chunk_sizes.retain_mut(|size| {
                if remaining == 0 {
                    return false;
                }
                *size = (*size).min(remaining);
                remaining -= *size;
                true
            });
            if remaining != 0 {
                return Err(PacketRequestBuildError::InvalidRequestPlan);
            }
        }
        materialize_packet_request(&layout, &Arc::from(data))
    }

    #[must_use]
    pub fn endpoint(&self) -> &PacketHttpEndpoint {
        &self.request.endpoint
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.request.method
    }

    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.request.base_path
    }

    #[must_use]
    pub fn base_query(&self) -> &str {
        &self.request.base_query
    }

    #[must_use]
    pub fn headers(&self) -> &[PacketHeader] {
        &self.request.headers
    }

    #[must_use]
    pub fn mutations(&self) -> &[PacketRequestMutation] {
        &self.mutations
    }

    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }
}

fn effective_padding_policy(plan: &XhttpPlan, native: bool) -> PaddingPolicy {
    let configured = plan.padding();
    let range = if configured.bytes() == Int32Range::default() {
        EffectiveRange::new(DEFAULT_PADDING_FROM, DEFAULT_PADDING_TO)
    } else {
        EffectiveRange::from_configured(configured.bytes())
    };
    if configured.obfs_mode() {
        PaddingPolicy {
            range,
            native,
            placement: configured.placement(),
            key: configured.key().to_owned(),
            header: configured.header().to_owned(),
            method: configured.method(),
        }
    } else {
        PaddingPolicy {
            range,
            native,
            placement: PaddingPlacement::QueryInHeader,
            key: "x_padding".to_owned(),
            header: "Referer".to_owned(),
            method: PaddingMethod::RepeatX,
        }
    }
}

fn validate_padding_policy(policy: &PaddingPolicy) -> Result<(), PacketRequestBuildError> {
    match policy.placement {
        PaddingPlacement::Header | PaddingPlacement::QueryInHeader => {
            if !valid_token(&policy.header) {
                return Err(PacketRequestBuildError::InvalidPlacementKey);
            }
        }
        PaddingPlacement::Cookie => {
            if !valid_token(&policy.key) {
                return Err(PacketRequestBuildError::InvalidPlacementKey);
            }
        }
        PaddingPlacement::Query => {
            if policy.key.is_empty() {
                return Err(PacketRequestBuildError::InvalidPlacementKey);
            }
        }
    }
    Ok(())
}

fn validate_placement_key(
    placement: MetadataPlacement,
    key: &str,
) -> Result<(), PacketRequestBuildError> {
    match placement {
        MetadataPlacement::Path => Ok(()),
        MetadataPlacement::Header | MetadataPlacement::Cookie if valid_token(key) => Ok(()),
        MetadataPlacement::Query if !key.is_empty() => Ok(()),
        _ => Err(PacketRequestBuildError::InvalidPlacementKey),
    }
}

fn validate_payload_policy(policy: &PayloadPolicy) -> Result<(), PacketRequestBuildError> {
    match policy.placement {
        UplinkDataPlacement::Body | UplinkDataPlacement::Auto => Ok(()),
        UplinkDataPlacement::Header | UplinkDataPlacement::Cookie if valid_token(&policy.key) => {
            Ok(())
        }
        _ => Err(PacketRequestBuildError::InvalidPlacementKey),
    }
}

fn validate_metadata_value(
    placement: MetadataPlacement,
    value: &str,
    empty_error: PacketRequestBuildError,
) -> Result<(), PacketRequestBuildError> {
    if value.is_empty() {
        return Err(empty_error);
    }
    let valid = match placement {
        MetadataPlacement::Path => !value.as_bytes().contains(&b'/'),
        MetadataPlacement::Header => valid_header_value(value.as_bytes()),
        MetadataPlacement::Cookie => valid_cookie_value(value.as_bytes()),
        MetadataPlacement::Query => true,
    };
    if !valid {
        return Err(PacketRequestBuildError::InvalidMetadataValue);
    }
    Ok(())
}

fn effective_payload_placement(placement: UplinkDataPlacement) -> UplinkDataPlacement {
    match placement {
        UplinkDataPlacement::Auto => UplinkDataPlacement::Body,
        other => other,
    }
}

fn effective_chunk_range(plan: &XhttpPlan) -> EffectiveRange {
    let configured = plan.uplink().chunk_size();
    if configured == Int32Range::default() {
        return match plan.uplink().data_placement() {
            UplinkDataPlacement::Cookie => {
                EffectiveRange::new(DEFAULT_COOKIE_CHUNK_FROM, DEFAULT_COOKIE_CHUNK_TO)
            }
            UplinkDataPlacement::Header => {
                EffectiveRange::new(DEFAULT_HEADER_CHUNK_FROM, DEFAULT_HEADER_CHUNK_TO)
            }
            UplinkDataPlacement::Auto | UplinkDataPlacement::Body => {
                let max_post = plan.stream_up().max_each_post_bytes();
                if max_post == Int32Range::default() {
                    EffectiveRange::new(DEFAULT_POST_BYTES, DEFAULT_POST_BYTES)
                } else {
                    EffectiveRange::from_configured(max_post)
                }
            }
        };
    }
    if configured.from() < MIN_CONFIGURED_CHUNK_BYTES {
        EffectiveRange::new(
            MIN_CONFIGURED_CHUNK_BYTES,
            configured.to().max(MIN_CONFIGURED_CHUNK_BYTES),
        )
    } else {
        EffectiveRange::from_configured(configured)
    }
}

fn freeze_payload<R: PacketRequestRandom>(
    policy: &PayloadPolicy,
    payload_len: usize,
    random: &mut R,
) -> Result<PacketPayloadMutation, PacketRequestBuildError> {
    match policy.placement {
        UplinkDataPlacement::Auto | UplinkDataPlacement::Body => Ok(PacketPayloadMutation::Body),
        UplinkDataPlacement::Header | UplinkDataPlacement::Cookie => {
            let encoded_len = raw_base64_url_len(payload_len)?;
            let chunk_sizes =
                sample_chunk_sizes(encoded_len, policy.chunk_range, policy.native, random)?;
            if policy.placement == UplinkDataPlacement::Header {
                Ok(PacketPayloadMutation::HeaderChunks {
                    key_prefix: format!("{}-", policy.key),
                    encoded_chunk_sizes: chunk_sizes,
                })
            } else {
                Ok(PacketPayloadMutation::CookieChunks {
                    key_prefix: format!("{}_", policy.key),
                    encoded_chunk_sizes: chunk_sizes,
                })
            }
        }
    }
}

fn freeze_padding<R: PacketRequestRandom>(
    policy: &PaddingPolicy,
    random: &mut R,
) -> Result<PacketPaddingMutation, PacketRequestBuildError> {
    let sampled = sample_effective_range(policy.range, policy.native, random)?;
    let target = usize::try_from(sampled).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
    let value = match policy.method {
        PaddingMethod::RepeatX => {
            let mut value = String::new();
            value
                .try_reserve_exact(target)
                .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
            value.extend(std::iter::repeat_n('X', target));
            value
        }
        PaddingMethod::Tokenish => {
            let value = random.tokenish_padding(target)?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(PacketRequestBuildError::InvalidTokenishPadding);
            }
            value
        }
    };

    Ok(PacketPaddingMutation {
        placement: policy.placement,
        key: policy.key.clone(),
        header: policy.header.clone(),
        value,
    })
}

fn sample_chunk_sizes<R: PacketRequestRandom>(
    encoded_len: usize,
    range: EffectiveRange,
    native: bool,
    random: &mut R,
) -> Result<Vec<usize>, PacketRequestBuildError> {
    if encoded_len == 0 {
        return Ok(Vec::new());
    }
    let lower = usize::try_from(range.from).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
    if lower == 0 {
        return Err(PacketRequestBuildError::RandomSampleOutOfRange);
    }
    let capacity = encoded_len
        .checked_add(lower - 1)
        .ok_or(PacketRequestBuildError::LengthOverflow)?
        / lower;
    let mut chunks = Vec::new();
    chunks
        .try_reserve(capacity)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    let mut remaining = encoded_len;
    while remaining > 0 {
        let sampled = usize::try_from(sample_effective_range(range, native, random)?)
            .map_err(|_| PacketRequestBuildError::LengthOverflow)?;
        let chunk = sampled.min(remaining);
        if chunk == 0 {
            return Err(PacketRequestBuildError::RandomSampleOutOfRange);
        }
        chunks.push(chunk);
        remaining -= chunk;
    }
    Ok(chunks)
}

fn sample_range<R: PacketRequestRandom>(
    range: EffectiveRange,
    random: &mut R,
) -> Result<i32, PacketRequestBuildError> {
    sample_effective_range(range, false, random)
}

fn sample_effective_range<R: PacketRequestRandom>(
    range: EffectiveRange,
    inclusive: bool,
    random: &mut R,
) -> Result<i32, PacketRequestBuildError> {
    if range.from == range.to {
        return Ok(range.from);
    }
    if range.from > range.to {
        return Err(PacketRequestBuildError::InvalidRequestPlan);
    }

    if inclusive {
        let sample = random.sample_inclusive(range.from, range.to)?;
        if sample < range.from || sample > range.to {
            return Err(PacketRequestBuildError::RandomSampleOutOfRange);
        }
        return Ok(sample);
    }

    // RangeConfig sampling delegates to half-open RandBetween: fixed ranges return the
    // fixed value, while non-fixed ranges are sampled as [from, to).
    let inclusive_upper = range
        .to
        .checked_sub(1)
        .ok_or(PacketRequestBuildError::InvalidRequestPlan)?;
    let sample = random.sample_inclusive(range.from, inclusive_upper)?;
    if sample < range.from || sample >= range.to {
        return Err(PacketRequestBuildError::RandomSampleOutOfRange);
    }
    Ok(sample)
}

fn sample_weighted_session_length<R: PacketRequestRandom>(
    base: usize,
    min_len: usize,
    max_len: usize,
    random: &mut R,
) -> Result<usize, PacketRequestBuildError> {
    // Max supported native session length is 128 and ASCII charset <= 256:
    // 256^128 = 2^1024 < 2^1152 (18 * 64-bit limbs).
    const LIMBS: usize = 18;
    type BigUint = [u64; LIMBS];

    fn mul_small(acc: &mut BigUint, factor: u64) -> Result<(), PacketRequestBuildError> {
        let mut carry: u128 = 0;
        for limb in acc.iter_mut() {
            let prod = u128::from(*limb) * u128::from(factor) + carry;
            let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = prod.to_le_bytes();
            *limb = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            carry = prod >> 64;
        }
        if carry != 0 {
            return Err(PacketRequestBuildError::LengthOverflow);
        }
        Ok(())
    }

    fn add_assign(acc: &mut BigUint, rhs: &BigUint) -> Result<(), PacketRequestBuildError> {
        let mut carry: u128 = 0;
        for (dst, src) in acc.iter_mut().zip(rhs.iter()) {
            let sum = u128::from(*dst) + u128::from(*src) + carry;
            let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = sum.to_le_bytes();
            *dst = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            carry = sum >> 64;
        }
        if carry != 0 {
            return Err(PacketRequestBuildError::LengthOverflow);
        }
        Ok(())
    }

    fn cmp_big(a: &BigUint, b: &BigUint) -> std::cmp::Ordering {
        for (lhs, rhs) in a.iter().zip(b.iter()).rev() {
            match lhs.cmp(rhs) {
                std::cmp::Ordering::Equal => {}
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit_length(a: &BigUint) -> usize {
        for (i, &limb) in a.iter().enumerate().rev() {
            if limb != 0 {
                return i * 64 + (64 - limb.leading_zeros() as usize);
            }
        }
        0
    }

    let base_u64 = u64::try_from(base).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
    let count = max_len
        .checked_sub(min_len)
        .and_then(|d| d.checked_add(1))
        .ok_or(PacketRequestBuildError::InvalidRequestPlan)?;
    let mut prefix: Vec<BigUint> = Vec::with_capacity(count);
    let mut power: BigUint = [0; LIMBS];
    power[0] = 1;
    for _ in 0..min_len {
        mul_small(&mut power, base_u64)?;
    }
    let mut cumulative: BigUint = [0; LIMBS];
    for idx in 0..count {
        if idx > 0 {
            mul_small(&mut power, base_u64)?;
        }
        add_assign(&mut cumulative, &power)?;
        prefix.push(cumulative);
    }
    let bits = bit_length(&cumulative);
    if bits == 0 {
        return Err(PacketRequestBuildError::InvalidRequestPlan);
    }
    let byte_count = bits.div_ceil(8);
    let top_bits = bits % 8;
    let top_mask: u8 = if top_bits == 0 { 0xff } else { (1_u8 << top_bits) - 1 };

    let chosen_offset = loop {
        let mut candidate: BigUint = [0; LIMBS];
        for byte_idx in 0..byte_count {
            let sampled = random.sample_inclusive(0, i32::from(u8::MAX))?;
            let mut byte =
                u8::try_from(sampled).map_err(|_| PacketRequestBuildError::RandomSampleOutOfRange)?;
            if byte_idx + 1 == byte_count {
                byte &= top_mask;
            }
            if let Some(slot) = candidate.get_mut(byte_idx / 8) {
                *slot |= u64::from(byte) << ((byte_idx % 8) * 8);
            }
        }
        if cmp_big(&candidate, &cumulative) == std::cmp::Ordering::Less {
            let pos = prefix
                .iter()
                .position(|limit| cmp_big(&candidate, limit) == std::cmp::Ordering::Less)
                .ok_or(PacketRequestBuildError::RandomSampleOutOfRange)?;
            break pos;
        }
    };
    Ok(min_len + chosen_offset)
}

fn generate_table_session_id<R: PacketRequestRandom>(
    table: &str,
    length: EffectiveRange,
    native_weighted: bool,
    random: &mut R,
) -> Result<String, PacketRequestBuildError> {
    let table = table.as_bytes();
    let Some(last_index) = table.len().checked_sub(1) else {
        return Err(PacketRequestBuildError::InvalidRequestPlan);
    };
    let last_index =
        i32::try_from(last_index).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
    let length = if native_weighted {
        if length.from <= 0 || length.from > length.to {
            return Err(PacketRequestBuildError::InvalidRequestPlan);
        }
        if length.from == length.to {
            length.from
        } else {
            let min_len =
                usize::try_from(length.from).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
            let max_len =
                usize::try_from(length.to).map_err(|_| PacketRequestBuildError::LengthOverflow)?;
            let chosen = sample_weighted_session_length(table.len(), min_len, max_len, random)?;
            i32::try_from(chosen).map_err(|_| PacketRequestBuildError::LengthOverflow)?
        }
    } else {
        sample_range(length, random)?
    };
    let length =
        usize::try_from(length).map_err(|_| PacketRequestBuildError::InvalidRequestPlan)?;
    if length == 0 {
        return Err(PacketRequestBuildError::InvalidRequestPlan);
    }

    let mut session_id = String::new();
    session_id
        .try_reserve_exact(length)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    for _ in 0..length {
        let index = random.sample_inclusive(0, last_index)?;
        if !(0..=last_index).contains(&index) {
            return Err(PacketRequestBuildError::RandomSampleOutOfRange);
        }
        let index =
            usize::try_from(index).map_err(|_| PacketRequestBuildError::RandomSampleOutOfRange)?;
        let byte = *table
            .get(index)
            .ok_or(PacketRequestBuildError::RandomSampleOutOfRange)?;
        session_id.push(char::from(byte));
    }
    Ok(session_id)
}

fn generate_uuid_v4<R: PacketRequestRandom>(
    random: &mut R,
) -> Result<String, PacketRequestBuildError> {
    let mut bytes = [0_u8; 16];
    for byte in &mut bytes {
        let sample = random.sample_inclusive(0, i32::from(u8::MAX))?;
        *byte =
            u8::try_from(sample).map_err(|_| PacketRequestBuildError::RandomSampleOutOfRange)?;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut session_id = String::new();
    session_id
        .try_reserve_exact(36)
        .map_err(|_| PacketRequestBuildError::AllocationFailed)?;
    for (index, byte) in bytes.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            session_id.push('-');
        }
        session_id.push(char::from(
            LOWER_HEX
                .get(usize::from(byte >> 4))
                .copied()
                .unwrap_or(b'0'),
        ));
        session_id.push(char::from(
            LOWER_HEX
                .get(usize::from(byte & 0x0f))
                .copied()
                .unwrap_or(b'0'),
        ));
    }
    Ok(session_id)
}

fn raw_base64_url_len(payload_len: usize) -> Result<usize, PacketRequestBuildError> {
    let groups = payload_len / 3;
    let extra = match payload_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    groups
        .checked_mul(4)
        .and_then(|base| base.checked_add(extra))
        .ok_or(PacketRequestBuildError::LengthOverflow)
}

fn normalize_path_query(raw: &str) -> (String, String) {
    let (path, query) = raw
        .split_once('?')
        .map_or((raw, ""), |(path, query)| (path, query));
    let mut normalized = path.to_owned();
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    (normalized, query.to_owned())
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn valid_header_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| !(*byte < b' ' && *byte != b'\t') && *byte != 0x7f)
}

fn valid_cookie_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| (0x20..0x7f).contains(byte) && !matches!(byte, b'"' | b';' | b'\\'))
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_packet_request_tests.rs"]
mod tests;
