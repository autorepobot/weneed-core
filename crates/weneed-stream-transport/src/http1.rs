// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::mem;

use crate::http_authority::parse_host_authority;

const DEFAULT_MAX_HEAD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_HEADERS: usize = 128;
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_TRAILER_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_TRAILERS: usize = 32;
const H1_DEFAULT_USER_AGENT: &[u8] = b"Go-http-client/1.1";

/// Hard allocation and grammar limits for the incremental HTTP/1 codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1CodecLimits {
    head_bytes: usize,
    headers: usize,
    body_bytes: usize,
    chunk_line_bytes: usize,
    trailer_bytes: usize,
    trailers: usize,
}

impl H1CodecLimits {
    /// Builds a complete non-zero HTTP/1 parser budget.
    ///
    /// # Errors
    ///
    /// Returns the exact zero-valued field instead of accepting an unbounded
    /// or unusable parser configuration.
    pub const fn new(
        max_head_bytes: usize,
        max_headers: usize,
        max_body_bytes: usize,
        max_chunk_line_bytes: usize,
        max_trailer_bytes: usize,
        max_trailers: usize,
    ) -> Result<Self, H1CodecLimitsError> {
        if max_head_bytes == 0 {
            return Err(H1CodecLimitsError::ZeroHeadBytes);
        }
        if max_headers == 0 {
            return Err(H1CodecLimitsError::ZeroHeaders);
        }
        if max_body_bytes == 0 {
            return Err(H1CodecLimitsError::ZeroBodyBytes);
        }
        if max_chunk_line_bytes == 0 {
            return Err(H1CodecLimitsError::ZeroChunkLineBytes);
        }
        if max_trailer_bytes == 0 {
            return Err(H1CodecLimitsError::ZeroTrailerBytes);
        }
        if max_trailers == 0 {
            return Err(H1CodecLimitsError::ZeroTrailers);
        }
        Ok(Self {
            head_bytes: max_head_bytes,
            headers: max_headers,
            body_bytes: max_body_bytes,
            chunk_line_bytes: max_chunk_line_bytes,
            trailer_bytes: max_trailer_bytes,
            trailers: max_trailers,
        })
    }

    #[must_use]
    pub const fn max_head_bytes(self) -> usize {
        self.head_bytes
    }

    #[must_use]
    pub const fn max_headers(self) -> usize {
        self.headers
    }

    #[must_use]
    pub const fn max_body_bytes(self) -> usize {
        self.body_bytes
    }

    #[must_use]
    pub const fn max_chunk_line_bytes(self) -> usize {
        self.chunk_line_bytes
    }

    #[must_use]
    pub const fn max_trailer_bytes(self) -> usize {
        self.trailer_bytes
    }

    #[must_use]
    pub const fn max_trailers(self) -> usize {
        self.trailers
    }
}

impl Default for H1CodecLimits {
    fn default() -> Self {
        Self {
            head_bytes: DEFAULT_MAX_HEAD_BYTES,
            headers: DEFAULT_MAX_HEADERS,
            body_bytes: DEFAULT_MAX_BODY_BYTES,
            chunk_line_bytes: DEFAULT_MAX_CHUNK_LINE_BYTES,
            trailer_bytes: DEFAULT_MAX_TRAILER_BYTES,
            trailers: DEFAULT_MAX_TRAILERS,
        }
    }
}

/// Invalid bounded-codec policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1CodecLimitsError {
    ZeroHeadBytes,
    ZeroHeaders,
    ZeroBodyBytes,
    ZeroChunkLineBytes,
    ZeroTrailerBytes,
    ZeroTrailers,
}

impl fmt::Display for H1CodecLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = match self {
            Self::ZeroHeadBytes => "maximum head bytes",
            Self::ZeroHeaders => "maximum header count",
            Self::ZeroBodyBytes => "maximum body bytes",
            Self::ZeroChunkLineBytes => "maximum chunk-line bytes",
            Self::ZeroTrailerBytes => "maximum trailer bytes",
            Self::ZeroTrailers => "maximum trailer count",
        };
        write!(formatter, "HTTP/1 {field} must be non-zero")
    }
}

impl Error for H1CodecLimitsError {}

/// Typed HTTP/1 grammar, framing, allocation, and size failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1CodecError {
    HeadTooLarge,
    TooManyHeaders,
    BodyTooLarge,
    ChunkLineTooLarge,
    TrailersTooLarge,
    TooManyTrailers,
    AllocationFailed,
    InvalidLineEnding,
    InvalidRequestLine,
    InvalidStatusLine,
    UnsupportedVersion,
    InvalidMethod,
    InvalidTarget,
    InvalidHeaderName,
    InvalidHeaderValue,
    ObsoleteLineFolding,
    MissingHost,
    MultipleHost,
    InvalidHost,
    RepeatedContentLength,
    InvalidContentLength,
    ConflictingBodyFraming,
    UnsupportedTransferEncoding,
    UnsupportedUpgrade,
    InvalidConnectionToken,
    InvalidChunkSize,
    InvalidChunkTerminator,
    UnexpectedEof,
    BodyLengthMismatch,
    InvalidStatus,
}

impl fmt::Display for H1CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::HeadTooLarge => "HTTP/1 message head exceeds its byte limit",
            Self::TooManyHeaders => "HTTP/1 message has too many header fields",
            Self::BodyTooLarge => "HTTP/1 message body exceeds its byte limit",
            Self::ChunkLineTooLarge => "HTTP/1 chunk line exceeds its byte limit",
            Self::TrailersTooLarge => "HTTP/1 trailers exceed their byte limit",
            Self::TooManyTrailers => "HTTP/1 message has too many trailer fields",
            Self::AllocationFailed => "HTTP/1 bounded allocation failed",
            Self::InvalidLineEnding => "HTTP/1 message contains an invalid line ending",
            Self::InvalidRequestLine => "HTTP/1 request line is malformed",
            Self::InvalidStatusLine => "HTTP/1 status line is malformed",
            Self::UnsupportedVersion => "HTTP/1 protocol version is unsupported",
            Self::InvalidMethod => "HTTP/1 method is invalid",
            Self::InvalidTarget => "HTTP/1 request target is invalid",
            Self::InvalidHeaderName => "HTTP/1 header name is invalid",
            Self::InvalidHeaderValue => "HTTP/1 header value is invalid",
            Self::ObsoleteLineFolding => "HTTP/1 obsolete folded headers are rejected",
            Self::MissingHost => "HTTP/1.1 request is missing Host",
            Self::MultipleHost => "HTTP/1 request contains multiple Host fields",
            Self::InvalidHost => "HTTP/1 Host field is invalid",
            Self::RepeatedContentLength => "HTTP/1 message repeats Content-Length",
            Self::InvalidContentLength => "HTTP/1 Content-Length is invalid",
            Self::ConflictingBodyFraming => {
                "HTTP/1 message combines Content-Length and Transfer-Encoding"
            }
            Self::UnsupportedTransferEncoding => {
                "HTTP/1 transfer coding is unsupported for this driver"
            }
            Self::UnsupportedUpgrade => "HTTP/1 protocol upgrade is unsupported",
            Self::InvalidConnectionToken => "HTTP/1 Connection token is invalid",
            Self::InvalidChunkSize => "HTTP/1 chunk size is invalid",
            Self::InvalidChunkTerminator => "HTTP/1 chunk data terminator is invalid",
            Self::UnexpectedEof => "HTTP/1 message ended before its framing completed",
            Self::BodyLengthMismatch => "HTTP/1 body length differs from Content-Length",
            Self::InvalidStatus => "HTTP/1 response status is invalid",
        })
    }
}

impl Error for H1CodecError {}

/// HTTP/1 wire version accepted by the POC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1Version {
    Http10,
    Http11,
}

/// One HTTP/1 field line. Name spelling and field order remain intact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1Header {
    name: String,
    value: Vec<u8>,
}

impl H1Header {
    /// Validates and constructs one ordered HTTP/1 field line.
    ///
    /// # Errors
    ///
    /// Rejects a non-token name or a value containing prohibited control
    /// bytes, including CR and LF.
    pub fn new(name: impl Into<String>, value: impl Into<Vec<u8>>) -> Result<Self, H1CodecError> {
        let name = name.into();
        let value = value.into();
        validate_header_name(name.as_bytes())?;
        validate_header_value(&value)?;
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

    fn from_wire(name: &[u8], value: &[u8]) -> Result<Self, H1CodecError> {
        validate_header_name(name)?;
        validate_header_value(value)?;
        Ok(Self {
            name: copy_ascii_string(name)?,
            value: copy_bytes(value)?,
        })
    }
}

/// Body boundary determined exclusively from a validated HTTP/1 head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

/// Incremental head parse result. `consumed` includes the terminal CRLFCRLF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H1HeadDecode<T> {
    Incomplete,
    Complete { head: T, consumed: usize },
}

/// Validated HTTP/1 request head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1RequestHead {
    method: String,
    target: String,
    version: H1Version,
    headers: Vec<H1Header>,
    framing: H1BodyFraming,
    keep_alive: bool,
}

impl H1RequestHead {
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub const fn version(&self) -> H1Version {
        self.version
    }

    #[must_use]
    pub fn headers(&self) -> &[H1Header] {
        &self.headers
    }

    #[must_use]
    pub const fn framing(&self) -> H1BodyFraming {
        self.framing
    }

    #[must_use]
    pub const fn keep_alive(&self) -> bool {
        self.keep_alive
    }
}

/// Validated final HTTP/1 response head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1ResponseHead {
    version: H1Version,
    status: u16,
    headers: Vec<H1Header>,
    framing: H1BodyFraming,
    keep_alive: bool,
}

impl H1ResponseHead {
    #[must_use]
    pub const fn version(&self) -> H1Version {
        self.version
    }

    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub fn headers(&self) -> &[H1Header] {
        &self.headers
    }

    #[must_use]
    pub const fn framing(&self) -> H1BodyFraming {
        self.framing
    }

    #[must_use]
    pub const fn keep_alive(&self) -> bool {
        self.keep_alive
    }
}

/// Parses one request head without consuming partial input.
///
/// # Errors
///
/// Returns a typed size, allocation, grammar, Host, framing, or upgrade error.
pub fn decode_h1_request_head(
    input: &[u8],
    limits: H1CodecLimits,
) -> Result<H1HeadDecode<H1RequestHead>, H1CodecError> {
    let Some((head_bytes, consumed)) = split_complete_head(input, limits.head_bytes)? else {
        return Ok(H1HeadDecode::Incomplete);
    };
    let lines = split_head_lines(head_bytes)?;
    let Some((request_line, field_lines)) = lines.split_first() else {
        return Err(H1CodecError::InvalidRequestLine);
    };
    let (method, target, version) = parse_request_line(request_line)?;
    let headers = parse_headers(field_lines, limits.headers)?;
    validate_host(version, &headers)?;
    let framing = resolve_framing(&headers, Some(limits.body_bytes))?;
    if version == H1Version::Http10 && framing == H1BodyFraming::Chunked {
        return Err(H1CodecError::UnsupportedTransferEncoding);
    }
    let connection = connection_directives(&headers)?;
    reject_upgrade(&headers, connection.upgrade)?;
    let keep_alive = keep_alive(version, connection, framing);
    Ok(H1HeadDecode::Complete {
        head: H1RequestHead {
            method,
            target,
            version,
            headers,
            framing,
            keep_alive,
        },
        consumed,
    })
}

/// Parses one response head without consuming partial input.
///
/// `request_method` is required to apply the HEAD no-body rule.
///
/// # Errors
///
/// Returns a typed size, allocation, grammar, framing, or upgrade error.
pub fn decode_h1_response_head(
    input: &[u8],
    request_method: &str,
    limits: H1CodecLimits,
) -> Result<H1HeadDecode<H1ResponseHead>, H1CodecError> {
    let Some((head_bytes, consumed)) = split_complete_head(input, limits.head_bytes)? else {
        return Ok(H1HeadDecode::Incomplete);
    };
    let lines = split_head_lines(head_bytes)?;
    let Some((status_line, field_lines)) = lines.split_first() else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    let (version, status) = parse_status_line(status_line)?;
    let headers = parse_headers(field_lines, limits.headers)?;
    let no_body = request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304);
    let mut framing = resolve_framing(&headers, (!no_body).then_some(limits.body_bytes))?;
    if version == H1Version::Http10 && framing == H1BodyFraming::Chunked {
        return Err(H1CodecError::UnsupportedTransferEncoding);
    }
    let connection = connection_directives(&headers)?;
    reject_upgrade(&headers, connection.upgrade || status == 101)?;
    if no_body {
        framing = H1BodyFraming::None;
    } else if framing == H1BodyFraming::None {
        framing = H1BodyFraming::CloseDelimited;
    }
    let keep_alive = keep_alive(version, connection, framing);
    Ok(H1HeadDecode::Complete {
        head: H1ResponseHead {
            version,
            status,
            headers,
            framing,
            keep_alive,
        },
        consumed,
    })
}

/// Borrowed request fields for deterministic HTTP/1.1 serialization.
#[derive(Clone, Copy, Debug)]
pub struct H1RequestToEncode<'a> {
    method: &'a str,
    target: &'a str,
    authority: &'a str,
    headers: &'a [H1Header],
    body: &'a [u8],
}

impl<'a> H1RequestToEncode<'a> {
    #[must_use]
    pub const fn new(
        method: &'a str,
        target: &'a str,
        authority: &'a str,
        headers: &'a [H1Header],
        body: &'a [u8],
    ) -> Self {
        Self {
            method,
            target,
            authority,
            headers,
            body,
        }
    }
}

/// Fully staged finite HTTP/1 request bytes and their reuse intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1EncodedRequest {
    bytes: Vec<u8>,
    connection_close: bool,
}

impl H1EncodedRequest {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub const fn connection_close(&self) -> bool {
        self.connection_close
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RequestHeaderState {
    user_agent: bool,
    accept_encoding: bool,
    range: bool,
    content_length: Option<usize>,
    connection: ConnectionDirectives,
}

/// Serializes one finite packet-style request without writing any I/O.
///
/// Header spelling and caller order are preserved after the mandatory `Host`
/// line. Default Go H1 User-Agent/Accept-Encoding fields and one authoritative
/// Content-Length are added only when absent.
///
/// # Errors
///
/// Rejects invalid request fields, conflicting framing, unsupported upgrade,
/// a mismatched caller Content-Length, or any configured size/allocation bound.
pub fn encode_h1_request(
    request: H1RequestToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<H1EncodedRequest, H1CodecError> {
    let (mut output, header_state) = encode_h1_request_prefix(request, limits)?;
    if !request.body.is_empty()
        || ["POST", "PUT", "PATCH"]
            .iter()
            .any(|method| request.method.eq_ignore_ascii_case(method))
        || header_state.content_length.is_some()
    {
        append_literal_header(
            &mut output,
            b"Content-Length",
            request.body.len().to_string().as_bytes(),
            limits.head_bytes,
        )?;
    }
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    output
        .try_reserve(request.body.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    output.extend_from_slice(request.body);
    Ok(H1EncodedRequest {
        bytes: output,
        connection_close: header_state.connection.close,
    })
}

#[cfg(feature = "transport-xhttp")]
/// # Errors
///
/// Returns `H1CodecError` if validation, state transition, or transport execution fails.
pub fn encode_h1_streaming_request_head(
    request: H1RequestToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<Vec<u8>, H1CodecError> {
    let (mut output, headers) = encode_h1_request_prefix(request, limits)?;
    if !request.body.is_empty() || headers.content_length.is_some() {
        return Err(H1CodecError::UnsupportedTransferEncoding);
    }
    if !headers.connection.close {
        append_literal_header(&mut output, b"Connection", b"close", limits.head_bytes)?;
    }
    append_literal_header(&mut output, b"Transfer-Encoding", b"chunked", limits.head_bytes)?;
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    Ok(output)
}

fn encode_h1_request_prefix(
    request: H1RequestToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<(Vec<u8>, RequestHeaderState), H1CodecError> {
    validate_method(request.method.as_bytes())?;
    validate_target(request.target.as_bytes())?;
    validate_host_value(request.authority.as_bytes())?;
    if request.body.len() > limits.body_bytes {
        return Err(H1CodecError::BodyTooLarge);
    }
    if request.headers.len() > limits.headers {
        return Err(H1CodecError::TooManyHeaders);
    }

    let header_state = inspect_request_headers(request.headers, request.body.len())?;

    let mut output = Vec::new();
    append_head(&mut output, request.method.as_bytes(), limits.head_bytes)?;
    append_head(&mut output, b" ", limits.head_bytes)?;
    append_head(&mut output, request.target.as_bytes(), limits.head_bytes)?;
    append_head(&mut output, b" HTTP/1.1\r\nHost: ", limits.head_bytes)?;
    append_head(&mut output, request.authority.as_bytes(), limits.head_bytes)?;
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if header.name.eq_ignore_ascii_case("user-agent") && header.value.is_empty() {
            continue;
        }
        append_header_line(&mut output, header, limits.head_bytes)?;
    }
    if !header_state.user_agent {
        append_literal_header(
            &mut output,
            b"User-Agent",
            H1_DEFAULT_USER_AGENT,
            limits.head_bytes,
        )?;
    }
    if !header_state.accept_encoding
        && !header_state.range
        && !request.method.eq_ignore_ascii_case("HEAD")
    {
        append_literal_header(&mut output, b"Accept-Encoding", b"gzip", limits.head_bytes)?;
    }
    Ok((output, header_state))
}

fn inspect_request_headers(
    headers: &[H1Header],
    body_length: usize,
) -> Result<RequestHeaderState, H1CodecError> {
    let mut state = RequestHeaderState::default();
    for header in headers {
        validate_header_name(header.name.as_bytes())?;
        validate_header_value(&header.value)?;
        if header.name.eq_ignore_ascii_case("host") {
            return Err(H1CodecError::MultipleHost);
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if state.content_length.is_some() {
                return Err(H1CodecError::RepeatedContentLength);
            }
            state.content_length = Some(parse_content_length(&header.value)?);
            continue;
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(H1CodecError::UnsupportedTransferEncoding);
        }
        if header.name.eq_ignore_ascii_case("upgrade") {
            return Err(H1CodecError::UnsupportedUpgrade);
        }
        if header.name.eq_ignore_ascii_case("connection") {
            merge_connection_tokens(&mut state.connection, &header.value)?;
        }
        state.user_agent |= header.name.eq_ignore_ascii_case("user-agent");
        state.accept_encoding |= header.name.eq_ignore_ascii_case("accept-encoding");
        state.range |= header.name.eq_ignore_ascii_case("range");
    }
    if state.connection.upgrade {
        return Err(H1CodecError::UnsupportedUpgrade);
    }
    if state
        .content_length
        .is_some_and(|length| length != body_length)
    {
        return Err(H1CodecError::BodyLengthMismatch);
    }
    Ok(state)
}

/// Borrowed response fields for deterministic finite-body serialization.
#[derive(Clone, Copy, Debug)]
pub struct H1ResponseToEncode<'a> {
    status: u16,
    headers: &'a [H1Header],
    body: &'a [u8],
    close: bool,
}

impl<'a> H1ResponseToEncode<'a> {
    #[must_use]
    pub const fn new(status: u16, headers: &'a [H1Header], body: &'a [u8], close: bool) -> Self {
        Self {
            status,
            headers,
            body,
            close,
        }
    }
}

/// Serializes one finite HTTP/1.1 response with authoritative Content-Length.
///
/// # Errors
///
/// Rejects invalid status/body combinations, caller-supplied framing or
/// connection fields, invalid fields, unsupported upgrade, and size limits.
pub fn encode_h1_response(
    response: H1ResponseToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<Vec<u8>, H1CodecError> {
    if !(100..=999).contains(&response.status) || response.status == 101 {
        return Err(H1CodecError::InvalidStatus);
    }
    if response.body.len() > limits.body_bytes {
        return Err(H1CodecError::BodyTooLarge);
    }
    if response.headers.len() > limits.headers {
        return Err(H1CodecError::TooManyHeaders);
    }
    if ((100..200).contains(&response.status) || matches!(response.status, 204 | 304))
        && !response.body.is_empty()
    {
        return Err(H1CodecError::BodyLengthMismatch);
    }
    for header in response.headers {
        validate_header_name(header.name.as_bytes())?;
        validate_header_value(&header.value)?;
        if header.name.eq_ignore_ascii_case("content-length") {
            return Err(H1CodecError::RepeatedContentLength);
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(H1CodecError::UnsupportedTransferEncoding);
        }
        if header.name.eq_ignore_ascii_case("connection") {
            return Err(H1CodecError::InvalidConnectionToken);
        }
        if header.name.eq_ignore_ascii_case("upgrade") {
            return Err(H1CodecError::UnsupportedUpgrade);
        }
    }

    let mut output = Vec::new();
    append_head(&mut output, b"HTTP/1.1 ", limits.head_bytes)?;
    append_head(
        &mut output,
        response.status.to_string().as_bytes(),
        limits.head_bytes,
    )?;
    append_head(&mut output, b" ", limits.head_bytes)?;
    append_head(
        &mut output,
        reason_phrase(response.status).as_bytes(),
        limits.head_bytes,
    )?;
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    for header in response.headers {
        append_header_line(&mut output, header, limits.head_bytes)?;
    }
    if response.close {
        append_literal_header(&mut output, b"Connection", b"close", limits.head_bytes)?;
    }
    if !((100..200).contains(&response.status) || matches!(response.status, 204 | 304)) {
        append_literal_header(
            &mut output,
            b"Content-Length",
            response.body.len().to_string().as_bytes(),
            limits.head_bytes,
        )?;
    }
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    output
        .try_reserve(response.body.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    output.extend_from_slice(response.body);
    Ok(output)
}

/// Borrowed response fields for deterministic chunked-body serialization.
///
/// Only the response head is serialized here. The caller remains responsible
/// for writing bounded HTTP/1 chunks and the terminal zero-sized chunk.
#[derive(Clone, Copy, Debug)]
pub struct H1StreamingResponseToEncode<'a> {
    status: u16,
    headers: &'a [H1Header],
    close: bool,
}

impl<'a> H1StreamingResponseToEncode<'a> {
    #[must_use]
    pub const fn new(status: u16, headers: &'a [H1Header], close: bool) -> Self {
        Self {
            status,
            headers,
            close,
        }
    }
}

/// Serializes one HTTP/1.1 response head whose body uses chunked framing.
///
/// # Errors
///
/// Rejects statuses without a response body, caller-supplied framing or
/// connection fields, invalid fields, unsupported upgrade, and head limits.
pub fn encode_h1_streaming_response_head(
    response: H1StreamingResponseToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<Vec<u8>, H1CodecError> {
    if !(100..=999).contains(&response.status) || response.status == 101 {
        return Err(H1CodecError::InvalidStatus);
    }
    if (100..200).contains(&response.status) || matches!(response.status, 204 | 304) {
        return Err(H1CodecError::BodyLengthMismatch);
    }
    if response.headers.len() > limits.headers {
        return Err(H1CodecError::TooManyHeaders);
    }
    for header in response.headers {
        validate_header_name(header.name.as_bytes())?;
        validate_header_value(&header.value)?;
        if header.name.eq_ignore_ascii_case("content-length") {
            return Err(H1CodecError::RepeatedContentLength);
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(H1CodecError::UnsupportedTransferEncoding);
        }
        if header.name.eq_ignore_ascii_case("connection") {
            return Err(H1CodecError::InvalidConnectionToken);
        }
        if header.name.eq_ignore_ascii_case("upgrade") {
            return Err(H1CodecError::UnsupportedUpgrade);
        }
    }

    let mut output = Vec::new();
    append_head(&mut output, b"HTTP/1.1 ", limits.head_bytes)?;
    append_head(
        &mut output,
        response.status.to_string().as_bytes(),
        limits.head_bytes,
    )?;
    append_head(&mut output, b" ", limits.head_bytes)?;
    append_head(
        &mut output,
        reason_phrase(response.status).as_bytes(),
        limits.head_bytes,
    )?;
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    for header in response.headers {
        append_header_line(&mut output, header, limits.head_bytes)?;
    }
    if response.close {
        append_literal_header(&mut output, b"Connection", b"close", limits.head_bytes)?;
    }
    append_literal_header(
        &mut output,
        b"Transfer-Encoding",
        b"chunked",
        limits.head_bytes,
    )?;
    append_head(&mut output, b"\r\n", limits.head_bytes)?;
    Ok(output)
}

/// Incremental chunked-body decode result. Bytes after `consumed` belong to
/// the next message and are intentionally left with the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ChunkProgress {
    consumed: usize,
    complete: bool,
}

impl H1ChunkProgress {
    #[must_use]
    pub const fn consumed(self) -> usize {
        self.consumed
    }

    #[must_use]
    pub const fn is_complete(self) -> bool {
        self.complete
    }
}

/// Stateful bounded decoder for HTTP/1 chunked bodies and trailers.
#[derive(Debug)]
pub struct H1ChunkDecoder {
    limits: H1CodecLimits,
    enforce_body_limit: bool,
    state: ChunkState,
    line: LineAccumulator,
    decoded: usize,
    trailer_bytes: usize,
    trailers: Vec<H1Header>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChunkState {
    Size,
    Data(usize),
    DataCr,
    DataLf,
    Trailers,
    Complete,
}

#[derive(Debug, Default)]
struct LineAccumulator {
    bytes: Vec<u8>,
}

impl H1ChunkDecoder {
    #[must_use]
    pub const fn new(limits: H1CodecLimits) -> Self {
        Self {
            limits,
            enforce_body_limit: true,
            state: ChunkState::Size,
            line: LineAccumulator { bytes: Vec::new() },
            decoded: 0,
            trailer_bytes: 0,
            trailers: Vec::new(),
        }
    }

    /// Creates a decoder for a long-lived streaming response. Grammar, chunk
    /// line, individual chunk, trailer, and allocation limits remain active;
    /// only the finite-message cumulative body limit is disabled.
    #[must_use]
    pub const fn new_streaming(limits: H1CodecLimits) -> Self {
        Self {
            limits,
            enforce_body_limit: false,
            state: ChunkState::Size,
            line: LineAccumulator { bytes: Vec::new() },
            decoded: 0,
            trailer_bytes: 0,
            trailers: Vec::new(),
        }
    }

    #[must_use]
    pub fn trailers(&self) -> &[H1Header] {
        &self.trailers
    }

    #[must_use]
    pub const fn decoded_bytes(&self) -> usize {
        self.decoded
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn diagnostic_state(&self) -> (&'static str, Option<usize>) {
        match self.state {
            ChunkState::Size => ("Size", None),
            ChunkState::Data(remaining) => ("Data", Some(remaining)),
            ChunkState::DataCr => ("DataCr", None),
            ChunkState::DataLf => ("DataLf", None),
            ChunkState::Trailers => ("Trailers", None),
            ChunkState::Complete => ("Complete", None),
        }
    }

    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, ChunkState::Complete)
    }

    /// Consumes as much chunked wire input as possible and appends decoded
    /// data to `output` without consuming bytes after the terminal trailers.
    ///
    /// # Errors
    ///
    /// Returns typed chunk grammar, line, trailer, body, or allocation errors.
    pub fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<H1ChunkProgress, H1CodecError> {
        let mut consumed = 0_usize;
        while consumed < input.len() && !self.is_complete() {
            match self.state {
                ChunkState::Size => {
                    let (used, line) = self.line.consume(
                        input.get(consumed..).unwrap_or(&[]),
                        self.limits.chunk_line_bytes,
                    )?;
                    consumed = consumed.saturating_add(used);
                    let Some(line) = line else {
                        break;
                    };
                    let size = parse_chunk_size(&line)?;
                    if size == 0 {
                        self.state = ChunkState::Trailers;
                    } else {
                        let next = self
                            .decoded
                            .checked_add(size)
                            .ok_or(H1CodecError::BodyTooLarge)?;
                        if size > self.limits.body_bytes
                            || (self.enforce_body_limit && next > self.limits.body_bytes)
                        {
                            return Err(H1CodecError::BodyTooLarge);
                        }
                        self.state = ChunkState::Data(size);
                    }
                }
                ChunkState::Data(remaining) => {
                    let available = input.get(consumed..).unwrap_or(&[]);
                    let take = remaining.min(available.len());
                    let Some(chunk) = available.get(..take) else {
                        break;
                    };
                    output
                        .try_reserve(take)
                        .map_err(|_| H1CodecError::AllocationFailed)?;
                    output.extend_from_slice(chunk);
                    consumed += take;
                    self.decoded += take;
                    self.state = if take == remaining {
                        ChunkState::DataCr
                    } else {
                        ChunkState::Data(remaining - take)
                    };
                }
                ChunkState::DataCr => {
                    if input.get(consumed) != Some(&b'\r') {
                        return Err(H1CodecError::InvalidChunkTerminator);
                    }
                    consumed += 1;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    if input.get(consumed) != Some(&b'\n') {
                        return Err(H1CodecError::InvalidChunkTerminator);
                    }
                    consumed += 1;
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => {
                    let before = consumed;
                    let (used, line) = self.line.consume(
                        input.get(consumed..).unwrap_or(&[]),
                        self.limits.trailer_bytes,
                    )?;
                    consumed = consumed.saturating_add(used);
                    self.trailer_bytes = self
                        .trailer_bytes
                        .checked_add(consumed - before)
                        .ok_or(H1CodecError::TrailersTooLarge)?;
                    if self.trailer_bytes > self.limits.trailer_bytes {
                        return Err(H1CodecError::TrailersTooLarge);
                    }
                    let Some(line) = line else {
                        break;
                    };
                    self.push_trailer_line(&line)?;
                }
                ChunkState::Complete => break,
            }
        }
        Ok(H1ChunkProgress {
            consumed,
            complete: self.is_complete(),
        })
    }

    fn push_trailer_line(&mut self, line: &[u8]) -> Result<(), H1CodecError> {
        if line.is_empty() {
            self.state = ChunkState::Complete;
            return Ok(());
        }
        if self.trailers.len() >= self.limits.trailers {
            return Err(H1CodecError::TooManyTrailers);
        }
        let trailer = parse_header_line(line)?;
        if trailer.name.eq_ignore_ascii_case("content-length")
            || trailer.name.eq_ignore_ascii_case("transfer-encoding")
            || trailer.name.eq_ignore_ascii_case("host")
        {
            return Err(H1CodecError::ConflictingBodyFraming);
        }
        self.trailers
            .try_reserve(1)
            .map_err(|_| H1CodecError::AllocationFailed)?;
        self.trailers.push(trailer);
        Ok(())
    }

    /// Verifies that an observed transport EOF occurred after the terminal
    /// chunk and trailers.
    ///
    /// # Errors
    ///
    /// Returns `UnexpectedEof` while any chunk or trailer is incomplete.
    pub fn finish_eof(&self) -> Result<(), H1CodecError> {
        if self.is_complete() {
            Ok(())
        } else {
            Err(H1CodecError::UnexpectedEof)
        }
    }
}

impl LineAccumulator {
    fn consume(
        &mut self,
        input: &[u8],
        maximum: usize,
    ) -> Result<(usize, Option<Vec<u8>>), H1CodecError> {
        for (index, byte) in input.iter().copied().enumerate() {
            if byte == b'\n' {
                if self.bytes.last() != Some(&b'\r') {
                    return Err(H1CodecError::InvalidLineEnding);
                }
                self.bytes.pop();
                let line = mem::take(&mut self.bytes);
                return Ok((index + 1, Some(line)));
            }
            if self.bytes.last() == Some(&b'\r') {
                return Err(H1CodecError::InvalidLineEnding);
            }
            if byte != b'\r' && self.bytes.len() >= maximum {
                return Err(H1CodecError::ChunkLineTooLarge);
            }
            self.bytes
                .try_reserve(1)
                .map_err(|_| H1CodecError::AllocationFailed)?;
            self.bytes.push(byte);
        }
        Ok((input.len(), None))
    }
}

fn split_complete_head(
    input: &[u8],
    maximum: usize,
) -> Result<Option<(&[u8], usize)>, H1CodecError> {
    let terminator = input.windows(4).position(|window| window == b"\r\n\r\n");
    match terminator {
        Some(index) => {
            let consumed = index.checked_add(4).ok_or(H1CodecError::HeadTooLarge)?;
            if consumed > maximum {
                return Err(H1CodecError::HeadTooLarge);
            }
            let head = input.get(..index).ok_or(H1CodecError::HeadTooLarge)?;
            Ok(Some((head, consumed)))
        }
        None if input.len() >= maximum => Err(H1CodecError::HeadTooLarge),
        None => Ok(None),
    }
}

fn split_head_lines(input: &[u8]) -> Result<Vec<&[u8]>, H1CodecError> {
    let mut lines = Vec::new();
    lines
        .try_reserve(input.len().saturating_div(16).saturating_add(1))
        .map_err(|_| H1CodecError::AllocationFailed)?;
    let mut remaining = input;
    loop {
        if let Some(index) = remaining.windows(2).position(|window| window == b"\r\n") {
            let Some((line, after_line)) = remaining.split_at_checked(index) else {
                return Err(H1CodecError::InvalidLineEnding);
            };
            validate_no_line_bytes(line)?;
            lines.push(line);
            remaining = after_line.get(2..).unwrap_or(&[]);
        } else {
            validate_no_line_bytes(remaining)?;
            lines.push(remaining);
            break;
        }
    }
    Ok(lines)
}

fn validate_no_line_bytes(line: &[u8]) -> Result<(), H1CodecError> {
    if line.contains(&b'\r') || line.contains(&b'\n') {
        Err(H1CodecError::InvalidLineEnding)
    } else {
        Ok(())
    }
}

fn parse_request_line(line: &[u8]) -> Result<(String, String, H1Version), H1CodecError> {
    let mut fields = line.split(|byte| *byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(H1CodecError::InvalidRequestLine);
    };
    validate_method(method)?;
    validate_target(target)?;
    Ok((
        copy_ascii_string(method)?,
        copy_ascii_string(target)?,
        parse_version(version)?,
    ))
}

fn parse_status_line(line: &[u8]) -> Result<(H1Version, u16), H1CodecError> {
    let Some(first_space) = line.iter().position(|byte| *byte == b' ') else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    let Some((version_bytes, after_version)) = line.split_at_checked(first_space) else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    let version = parse_version(version_bytes)?;
    let Some(after_space) = after_version.get(1..) else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    let Some((&[d0, d1, d2], after_status)) = after_space.split_first_chunk::<3>() else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    if ![d0, d1, d2].iter().all(u8::is_ascii_digit)
        || after_status
            .first()
            .is_some_and(|separator| *separator != b' ')
    {
        return Err(H1CodecError::InvalidStatusLine);
    }
    if let Some(reason) = after_status.get(1..) {
        validate_header_value(reason)?;
    }
    let status = u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0');
    if status < 100 {
        return Err(H1CodecError::InvalidStatus);
    }
    Ok((version, status))
}

fn parse_version(input: &[u8]) -> Result<H1Version, H1CodecError> {
    match input {
        b"HTTP/1.0" => Ok(H1Version::Http10),
        b"HTTP/1.1" => Ok(H1Version::Http11),
        _ => Err(H1CodecError::UnsupportedVersion),
    }
}

fn parse_headers(lines: &[&[u8]], maximum: usize) -> Result<Vec<H1Header>, H1CodecError> {
    if lines.len() > maximum {
        return Err(H1CodecError::TooManyHeaders);
    }
    let mut headers = Vec::new();
    headers
        .try_reserve(lines.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    for line in lines {
        if line
            .first()
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            return Err(H1CodecError::ObsoleteLineFolding);
        }
        if line.is_empty() {
            return Err(H1CodecError::InvalidHeaderName);
        }
        headers.push(parse_header_line(line)?);
    }
    Ok(headers)
}

fn parse_header_line(line: &[u8]) -> Result<H1Header, H1CodecError> {
    let Some(separator) = line.iter().position(|byte| *byte == b':') else {
        return Err(H1CodecError::InvalidHeaderName);
    };
    let Some((name, rest)) = line.split_at_checked(separator) else {
        return Err(H1CodecError::InvalidHeaderName);
    };
    let value = trim_ows(rest.get(1..).unwrap_or(&[]));
    H1Header::from_wire(name, value)
}

fn validate_method(method: &[u8]) -> Result<(), H1CodecError> {
    if method.is_empty() || !method.iter().copied().all(is_token_byte) {
        Err(H1CodecError::InvalidMethod)
    } else {
        Ok(())
    }
}

fn validate_target(target: &[u8]) -> Result<(), H1CodecError> {
    if target.is_empty()
        || !matches!(target.first(), Some(b'/' | b'*'))
        || target.iter().any(|byte| *byte <= b' ' || *byte >= 0x7f)
    {
        Err(H1CodecError::InvalidTarget)
    } else {
        Ok(())
    }
}

fn validate_header_name(name: &[u8]) -> Result<(), H1CodecError> {
    if name.is_empty() || !name.iter().copied().all(is_token_byte) {
        Err(H1CodecError::InvalidHeaderName)
    } else {
        Ok(())
    }
}

fn validate_header_value(value: &[u8]) -> Result<(), H1CodecError> {
    if value
        .iter()
        .copied()
        .all(|byte| byte == b'\t' || byte == b' ' || (0x21..=0x7e).contains(&byte) || byte >= 0x80)
    {
        Ok(())
    } else {
        Err(H1CodecError::InvalidHeaderValue)
    }
}

const fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z'
            | b'^'..=b'z' | b'|' | b'~'
    )
}

fn validate_host(version: H1Version, headers: &[H1Header]) -> Result<(), H1CodecError> {
    let mut hosts = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"));
    match (hosts.next(), hosts.next(), version) {
        (None, _, H1Version::Http11) => Err(H1CodecError::MissingHost),
        (None, _, H1Version::Http10) => Ok(()),
        (Some(_), Some(_), _) => Err(H1CodecError::MultipleHost),
        (Some(host), None, _) => validate_host_value(&host.value),
    }
}

fn validate_host_value(value: &[u8]) -> Result<(), H1CodecError> {
    let Ok(value) = std::str::from_utf8(value) else {
        return Err(H1CodecError::InvalidHost);
    };
    if parse_host_authority(value).is_none() {
        Err(H1CodecError::InvalidHost)
    } else {
        Ok(())
    }
}

fn resolve_framing(
    headers: &[H1Header],
    maximum_body: Option<usize>,
) -> Result<H1BodyFraming, H1CodecError> {
    let mut content_length = None;
    let mut transfer_codings = Vec::new();
    for header in headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(H1CodecError::RepeatedContentLength);
            }
            content_length = Some(content_length_digits(&header.value)?);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in header.value.split(|byte| *byte == b',') {
                let coding = trim_ows(coding);
                if coding.is_empty() || !coding.iter().copied().all(is_token_byte) {
                    return Err(H1CodecError::UnsupportedTransferEncoding);
                }
                transfer_codings
                    .try_reserve(1)
                    .map_err(|_| H1CodecError::AllocationFailed)?;
                transfer_codings.push(coding);
            }
        }
    }
    if content_length.is_some() && !transfer_codings.is_empty() {
        return Err(H1CodecError::ConflictingBodyFraming);
    }
    if !transfer_codings.is_empty()
        && (transfer_codings.len() != 1
            || transfer_codings
                .first()
                .is_none_or(|coding| !coding.eq_ignore_ascii_case(b"chunked")))
    {
        return Err(H1CodecError::UnsupportedTransferEncoding);
    }
    if !transfer_codings.is_empty() {
        return Ok(H1BodyFraming::Chunked);
    }
    // A HEAD or 304 Content-Length describes the selected representation.
    // Validate the field and framing conflicts even when no body is read,
    // but never convert a metadata-only decimal into a native index.
    let (Some(digits), Some(limit)) = (content_length, maximum_body) else {
        return Ok(H1BodyFraming::None);
    };
    let length = decimal_length(digits)
        .filter(|length| *length <= limit)
        .ok_or(H1CodecError::BodyTooLarge)?;
    Ok(H1BodyFraming::ContentLength(length))
}

fn content_length_digits(value: &[u8]) -> Result<&[u8], H1CodecError> {
    let value = trim_ows(value);
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(H1CodecError::InvalidContentLength);
    }
    Ok(value)
}

fn decimal_length(digits: &[u8]) -> Option<usize> {
    digits.iter().try_fold(0usize, |length, digit| {
        length.checked_mul(10)?.checked_add(usize::from(*digit - b'0'))
    })
}

fn parse_content_length(value: &[u8]) -> Result<usize, H1CodecError> {
    decimal_length(content_length_digits(value)?).ok_or(H1CodecError::InvalidContentLength)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ConnectionDirectives {
    close: bool,
    keep_alive: bool,
    upgrade: bool,
}

fn connection_directives(headers: &[H1Header]) -> Result<ConnectionDirectives, H1CodecError> {
    let mut directives = ConnectionDirectives::default();
    for header in headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("connection"))
    {
        merge_connection_tokens(&mut directives, &header.value)?;
    }
    Ok(directives)
}

fn merge_connection_tokens(
    directives: &mut ConnectionDirectives,
    value: &[u8],
) -> Result<(), H1CodecError> {
    for token in value.split(|byte| *byte == b',') {
        let token = trim_ows(token);
        if !token.is_empty() && !token.iter().copied().all(is_token_byte) {
            return Err(H1CodecError::InvalidConnectionToken);
        }
        directives.close |= token.eq_ignore_ascii_case(b"close");
        directives.keep_alive |= token.eq_ignore_ascii_case(b"keep-alive");
        directives.upgrade |= token.eq_ignore_ascii_case(b"upgrade");
    }
    Ok(())
}

fn reject_upgrade(headers: &[H1Header], connection_upgrade: bool) -> Result<(), H1CodecError> {
    if connection_upgrade
        || headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("upgrade"))
    {
        Err(H1CodecError::UnsupportedUpgrade)
    } else {
        Ok(())
    }
}

const fn keep_alive(
    version: H1Version,
    connection: ConnectionDirectives,
    framing: H1BodyFraming,
) -> bool {
    if connection.close || matches!(framing, H1BodyFraming::CloseDelimited) {
        return false;
    }
    match version {
        H1Version::Http11 => true,
        H1Version::Http10 => connection.keep_alive,
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, H1CodecError> {
    let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
    let (size, extensions) = line.split_at_checked(digits).ok_or(H1CodecError::InvalidChunkSize)?;
    if size.is_empty() || !valid_chunk_extensions(extensions) {
        return Err(H1CodecError::InvalidChunkSize);
    }
    let mut parsed = 0_usize;
    for digit in size {
        let value = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return Err(H1CodecError::InvalidChunkSize),
        };
        parsed = parsed
            .checked_mul(16)
            .and_then(|parsed| parsed.checked_add(usize::from(value)))
            .ok_or(H1CodecError::InvalidChunkSize)?;
    }
    Ok(parsed)
}

// RFC 9112 section 7.1.1. BWS before a semicolon belongs to the
// extension, never to a bare size. The extension value may contain quoted
// semicolons and escaped quotes, so splitting on every semicolon is unsafe.
fn valid_chunk_extensions(mut tail: &[u8]) -> bool {
    while !tail.is_empty() {
        let Some(after_separator) = skip_ows(tail).strip_prefix(b";") else {
            return false;
        };
        let Some(after_name) = after_token(skip_ows(after_separator)) else {
            return false;
        };
        tail = skip_ows(after_name);
        if let Some(after_equals) = tail.strip_prefix(b"=") {
            let value = skip_ows(after_equals);
            let after_value = match value.strip_prefix(b"\"") {
                Some(quoted) => after_quoted_value(quoted),
                None => after_token(value),
            };
            let Some(rest) = after_value else {
                return false;
            };
            // Preserve receiver tolerance for padding after a complete
            // extension while still requiring a valid name and value.
            tail = skip_ows(rest);
        }
    }
    true
}

fn after_token(input: &[u8]) -> Option<&[u8]> {
    let len = input.iter().take_while(|&&b| is_token_byte(b)).count();
    if len == 0 { None } else { input.get(len..) }
}

fn after_quoted_value(mut input: &[u8]) -> Option<&[u8]> {
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'"' => return Some(rest),
            b'\\' => {
                let (&escaped, tail) = rest.split_first()?;
                if !matches!(escaped, b'\t' | b' '..=b'~' | 0x80..=0xff) {
                    return None;
                }
                input = tail;
            }
            b'\t' | b' '..=b'~' | 0x80..=0xff => {}
            _ => return None,
        }
    }
    None
}

fn append_header_line(
    output: &mut Vec<u8>,
    header: &H1Header,
    maximum: usize,
) -> Result<(), H1CodecError> {
    append_literal_header(output, header.name.as_bytes(), &header.value, maximum)
}

fn append_literal_header(
    output: &mut Vec<u8>,
    name: &[u8],
    value: &[u8],
    maximum: usize,
) -> Result<(), H1CodecError> {
    validate_header_name(name)?;
    validate_header_value(value)?;
    append_head(output, name, maximum)?;
    append_head(output, b": ", maximum)?;
    append_head(output, value, maximum)?;
    append_head(output, b"\r\n", maximum)
}

fn append_head(output: &mut Vec<u8>, bytes: &[u8], maximum: usize) -> Result<(), H1CodecError> {
    let next = output
        .len()
        .checked_add(bytes.len())
        .ok_or(H1CodecError::HeadTooLarge)?;
    if next > maximum {
        return Err(H1CodecError::HeadTooLarge);
    }
    output
        .try_reserve(bytes.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn copy_ascii_string(bytes: &[u8]) -> Result<String, H1CodecError> {
    let value = std::str::from_utf8(bytes).map_err(|_| H1CodecError::InvalidHeaderValue)?;
    let mut output = String::new();
    output
        .try_reserve(value.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    output.push_str(value);
    Ok(output)
}

fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, H1CodecError> {
    let mut output = Vec::new();
    output
        .try_reserve(bytes.len())
        .map_err(|_| H1CodecError::AllocationFailed)?;
    output.extend_from_slice(bytes);
    Ok(output)
}

fn skip_ows(mut input: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = input.split_first() {
        if matches!(first, b' ' | b'\t') {
            input = rest;
        } else {
            break;
        }
    }
    input
}

fn trim_ows(input: &[u8]) -> &[u8] {
    let mut input = skip_ows(input);
    while let Some((&last, rest)) = input.split_last() {
        if matches!(last, b' ' | b'\t') {
            input = rest;
        } else {
            break;
        }
    }
    input
}

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/http1_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests/http1_connection_empty_list_tests.rs"]
mod http1_connection_empty_list_tests;

#[cfg(test)]
#[path = "unit_tests/http1_framing_tests.rs"]
mod http1_framing_tests;
