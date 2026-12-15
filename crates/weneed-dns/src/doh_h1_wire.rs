// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded HTTP/1.1 client wire encoder, response-head parser, and chunked
//! body decoder used by DoH-over-HTTP/1.1 (`configured_doh::http1`).
//!
//! Preserves exact RFC 9112 grammar, allocation bounds, framing conflict
//! rejection, and chunked decoding semantics without depending on `weneed-xhttp`.

use std::mem;

use http::uri::Authority;

const H1_DEFAULT_USER_AGENT: &[u8] = b"curl/8.12.1";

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
    /// Creates validated non-zero HTTP/1.1 codec bounds.
    ///
    /// # Errors
    ///
    /// Returns an error message if any limit is zero.
    pub const fn new(
        max_head_bytes: usize,
        max_headers: usize,
        max_body_bytes: usize,
        max_chunk_line_bytes: usize,
        max_trailer_bytes: usize,
        max_trailers: usize,
    ) -> Result<Self, &'static str> {
        if max_head_bytes == 0
            || max_headers == 0
            || max_body_bytes == 0
            || max_chunk_line_bytes == 0
            || max_trailer_bytes == 0
            || max_trailers == 0
        {
            return Err("HTTP/1 codec limits must be non-zero");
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
    pub(crate) const fn new_clamped(
        max_head_bytes: usize,
        max_headers: usize,
        max_body_bytes: usize,
        max_chunk_line_bytes: usize,
        max_trailer_bytes: usize,
        max_trailers: usize,
    ) -> Self {
        const fn at_least_one(value: usize) -> usize {
            if value == 0 { 1 } else { value }
        }
        Self {
            head_bytes: at_least_one(max_head_bytes),
            headers: at_least_one(max_headers),
            body_bytes: at_least_one(max_body_bytes),
            chunk_line_bytes: at_least_one(max_chunk_line_bytes),
            trailer_bytes: at_least_one(max_trailer_bytes),
            trailers: at_least_one(max_trailers),
        }
    }
}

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
    InvalidStatusLine,
    UnsupportedVersion,
    InvalidMethod,
    InvalidTarget,
    InvalidHeaderName,
    InvalidHeaderValue,
    ObsoleteLineFolding,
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
    BodyLengthMismatch,
    InvalidStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1Version {
    Http10,
    Http11,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1Header {
    name: String,
    value: Vec<u8>,
}

impl H1Header {
    /// Constructs a validated HTTP/1.1 header name/value pair.
    ///
    /// # Errors
    ///
    /// Returns [`H1CodecError::InvalidHeaderName`] or [`H1CodecError::InvalidHeaderValue`]
    /// if the name or value violates RFC 9110/9112 syntax.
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum H1HeadDecode<T> {
    Incomplete,
    Complete { head: T, consumed: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1ResponseHead {
    status: u16,
    headers: Vec<H1Header>,
    framing: H1BodyFraming,
}

impl H1ResponseHead {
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
}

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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H1EncodedRequest {
    bytes: Vec<u8>,
}

impl H1EncodedRequest {
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ConnectionDirectives {
    close: bool,
    keep_alive: bool,
    upgrade: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RequestHeaderState {
    user_agent: bool,
    accept_encoding: bool,
    range: bool,
    content_length: Option<usize>,
    connection: ConnectionDirectives,
}

/// Decodes a bounded HTTP/1.1 response head from `input`.
///
/// # Errors
///
/// Returns [`H1CodecError`] when the response head exceeds `limits`, violates RFC 9112
/// framing/header rules, or attempts an unsupported upgrade or transfer coding.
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
    let mut framing = resolve_framing(&headers, limits.body_bytes)?;
    if version == H1Version::Http10 && framing == H1BodyFraming::Chunked {
        return Err(H1CodecError::UnsupportedTransferEncoding);
    }
    let connection = connection_directives(&headers)?;
    reject_upgrade(&headers, connection.upgrade || status == 101)?;
    if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304)
    {
        framing = H1BodyFraming::None;
    } else if framing == H1BodyFraming::None {
        framing = H1BodyFraming::CloseDelimited;
    }
    Ok(H1HeadDecode::Complete {
        head: H1ResponseHead {
            status,
            headers,
            framing,
        },
        consumed,
    })
}

/// Encodes an HTTP/1.1 request and body into wire bytes under `limits`.
///
/// # Errors
///
/// Returns [`H1CodecError`] when the request line, host, headers, or body violate RFC 9112
/// validation or exceed `limits`.
pub fn encode_h1_request(
    request: H1RequestToEncode<'_>,
    limits: H1CodecLimits,
) -> Result<H1EncodedRequest, H1CodecError> {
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
        append_literal_header(
            &mut output,
            header.name.as_bytes(),
            &header.value,
            limits.head_bytes,
        )?;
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
    Ok(H1EncodedRequest { bytes: output })
}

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

#[derive(Debug)]
pub struct H1ChunkDecoder {
    limits: H1CodecLimits,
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
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, ChunkState::Complete)
    }

    /// Decodes chunked HTTP/1.1 body bytes from `input` into `output`.
    ///
    /// # Errors
    ///
    /// Returns [`H1CodecError`] when chunk syntax, terminators, trailers, or configured size
    /// limits are violated.
    pub fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<H1ChunkProgress, H1CodecError> {
        let mut rest = input;
        while !rest.is_empty() && !self.is_complete() {
            match self.state {
                ChunkState::Size => {
                    let (used, line) = self.line.consume(rest, self.limits.chunk_line_bytes)?;
                    let (_, tail) = rest
                        .split_at_checked(used)
                        .ok_or(H1CodecError::InvalidChunkSize)?;
                    rest = tail;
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
                        if size > self.limits.body_bytes || next > self.limits.body_bytes {
                            return Err(H1CodecError::BodyTooLarge);
                        }
                        self.state = ChunkState::Data(size);
                    }
                }
                ChunkState::Data(remaining) => {
                    let take = remaining.min(rest.len());
                    let (chunk, tail) = rest
                        .split_at_checked(take)
                        .ok_or(H1CodecError::InvalidChunkSize)?;
                    output
                        .try_reserve(take)
                        .map_err(|_| H1CodecError::AllocationFailed)?;
                    output.extend_from_slice(chunk);
                    rest = tail;
                    self.decoded += take;
                    self.state = if take == remaining {
                        ChunkState::DataCr
                    } else {
                        ChunkState::Data(remaining - take)
                    };
                }
                ChunkState::DataCr => {
                    let Some((b'\r', tail)) = rest.split_first() else {
                        return Err(H1CodecError::InvalidChunkTerminator);
                    };
                    rest = tail;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    let Some((b'\n', tail)) = rest.split_first() else {
                        return Err(H1CodecError::InvalidChunkTerminator);
                    };
                    rest = tail;
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => {
                    let (used, line) = self.line.consume(rest, self.limits.trailer_bytes)?;
                    let (_, tail) = rest
                        .split_at_checked(used)
                        .ok_or(H1CodecError::InvalidLineEnding)?;
                    rest = tail;
                    self.trailer_bytes = self
                        .trailer_bytes
                        .checked_add(used)
                        .ok_or(H1CodecError::TrailersTooLarge)?;
                    if self.trailer_bytes > self.limits.trailer_bytes {
                        return Err(H1CodecError::TrailersTooLarge);
                    }
                    let Some(line) = line else {
                        break;
                    };
                    if line.is_empty() {
                        self.state = ChunkState::Complete;
                        continue;
                    }
                    self.push_trailer(&line)?;
                }
                ChunkState::Complete => break,
            }
        }
        Ok(H1ChunkProgress {
            consumed: input.len().saturating_sub(rest.len()),
            complete: self.is_complete(),
        })
    }

    fn push_trailer(&mut self, line: &[u8]) -> Result<(), H1CodecError> {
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
            let (line, tail) = remaining
                .split_at_checked(index)
                .ok_or(H1CodecError::InvalidLineEnding)?;
            validate_no_line_bytes(line)?;
            lines.push(line);
            remaining = tail.get(2..).ok_or(H1CodecError::InvalidLineEnding)?;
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

fn parse_status_line(line: &[u8]) -> Result<(H1Version, u16), H1CodecError> {
    let Some(first_space) = line.iter().position(|byte| *byte == b' ') else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    let (version_bytes, after_version) = line
        .split_at_checked(first_space)
        .ok_or(H1CodecError::InvalidStatusLine)?;
    let version = parse_version(version_bytes)?;
    let after_space = after_version
        .get(1..)
        .ok_or(H1CodecError::InvalidStatusLine)?;
    let Some(([d0, d1, d2], tail)) = after_space.split_first_chunk::<3>() else {
        return Err(H1CodecError::InvalidStatusLine);
    };
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return Err(H1CodecError::InvalidStatusLine);
    }
    if let Some((separator, reason)) = tail.split_first() {
        if *separator != b' ' {
            return Err(H1CodecError::InvalidStatusLine);
        }
        validate_header_value(reason)?;
    }
    let status = u16::from(d0 - b'0') * 100
        + u16::from(d1 - b'0') * 10
        + u16::from(d2 - b'0');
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
    let (name, rest) = line
        .split_at_checked(separator)
        .ok_or(H1CodecError::InvalidHeaderName)?;
    let value = trim_ows(rest.get(1..).ok_or(H1CodecError::InvalidHeaderName)?);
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

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

fn validate_host_value(value: &[u8]) -> Result<(), H1CodecError> {
    let Ok(value) = std::str::from_utf8(value) else {
        return Err(H1CodecError::InvalidHost);
    };
    if value.is_empty() || value.contains('@') || value.parse::<Authority>().is_err() {
        return Err(H1CodecError::InvalidHost);
    }
    if let Some(after_open) = value.strip_prefix('[') {
        let Some((ip_text, tail)) = after_open.split_once(']') else {
            return Err(H1CodecError::InvalidHost);
        };
        if ip_text.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(H1CodecError::InvalidHost);
        }
        if !tail.is_empty()
            && tail
                .strip_prefix(':')
                .and_then(parse_nonzero_ascii_port)
                .is_none()
        {
            return Err(H1CodecError::InvalidHost);
        }
        return Ok(());
    }
    if value.contains(['[', ']']) {
        return Err(H1CodecError::InvalidHost);
    }
    if let Some((host, port_str)) = value.split_once(':')
        && (host.is_empty() || parse_nonzero_ascii_port(port_str).is_none())
    {
        return Err(H1CodecError::InvalidHost);
    }
    Ok(())
}

fn resolve_framing(
    headers: &[H1Header],
    maximum_body: usize,
) -> Result<H1BodyFraming, H1CodecError> {
    let mut content_length = None;
    let mut transfer_codings = Vec::new();
    for header in headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(H1CodecError::RepeatedContentLength);
            }
            content_length = Some(parse_content_length(&header.value)?);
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
    match transfer_codings.as_slice() {
        [] => {}
        [coding] if coding.eq_ignore_ascii_case(b"chunked") => {
            return Ok(H1BodyFraming::Chunked);
        }
        _ => return Err(H1CodecError::UnsupportedTransferEncoding),
    }
    match content_length {
        Some(length) => {
            if length > maximum_body {
                Err(H1CodecError::BodyTooLarge)
            } else {
                Ok(H1BodyFraming::ContentLength(length))
            }
        }
        None => Ok(H1BodyFraming::None),
    }
}

fn parse_content_length(value: &[u8]) -> Result<usize, H1CodecError> {
    let value = trim_ows(value);
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(H1CodecError::InvalidContentLength);
    }
    let mut length = 0_usize;
    for digit in value {
        length = length
            .checked_mul(10)
            .and_then(|length| length.checked_add(usize::from(*digit - b'0')))
            .ok_or(H1CodecError::InvalidContentLength)?;
    }
    Ok(length)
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
        if token.is_empty() || !token.iter().copied().all(is_token_byte) {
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

fn parse_chunk_size(line: &[u8]) -> Result<usize, H1CodecError> {
    let (size, extension) = if let Some(separator) = line.iter().position(|byte| *byte == b';') {
        let (size, rest) = line
            .split_at_checked(separator)
            .ok_or(H1CodecError::InvalidChunkSize)?;
        (size, rest.get(1..))
    } else {
        (line, None)
    };
    let size = trim_ows(size);
    if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
        return Err(H1CodecError::InvalidChunkSize);
    }
    if extension.is_some_and(|extension| extension.iter().any(|byte| *byte < b' ' || *byte == 0x7f))
    {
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

fn trim_ows(mut input: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\t', rest)) = input.split_first() {
        input = rest;
    }
    while let Some((b' ' | b'\t', rest)) = input.split_last() {
        input = rest;
    }
    input
}

#[cfg(test)]
mod tests {
    use super::validate_host_value;

    #[test]
    fn validate_host_value_enforces_strict_ports_and_ipv6() {
        for ok in [
            b"dns.example".as_slice(),
            b"dns.example:443",
            b"1.1.1.1:443",
            b"[::1]",
            b"[2001:db8::1]:8443",
        ] {
            assert!(
                validate_host_value(ok).is_ok(),
                "expected valid host {:?}",
                std::str::from_utf8(ok)
            );
        }
        for bad in [
            b"".as_slice(),
            b":443",
            b"user@dns.example",
            b"dns.example:0",
            b"dns.example:65536",
            b"dns.example:abc",
            b"dns.example:+443",
            b"dns.example:",
            b"[::1]:0",
            b"[::1]:65536",
            b"[::1]garbage",
            b"[::1]garbage:443",
            b"[not-ipv6]",
        ] {
            assert!(
                validate_host_value(bad).is_err(),
                "expected invalid host {:?}",
                std::str::from_utf8(bad)
            );
        }
    }
}
