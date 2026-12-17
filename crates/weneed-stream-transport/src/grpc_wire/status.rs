// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, io};

use http::{HeaderMap, StatusCode, header::CONTENT_TYPE};

use super::{GrpcMode, WireError};

const MAX_METADATA_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StatusPolicy {
    #[default]
    Strict,
    /// Only a normal, error-free, complete Tun response `END_STREAM` may use it.
    TunLegacyMissingStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseCompletion {
    GrpcOk,
    /// The peer supplied no grpc-status. This is never reported as status 0.
    LegacyMissingStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponseError {
    Wire(WireError),
    HttpStatus(u16),
    InvalidContentType,
    UnsupportedEncoding,
    MetadataTooLarge,
    HeadersAlreadyReceived,
    MissingResponseHeaders,
    UnexpectedTrailers,
    StatusBeforeEndStream,
    MissingGrpcStatus,
    MalformedGrpcStatus,
    DuplicateGrpcStatus,
    ConflictingGrpcStatus { first: u32, second: u32 },
    DuplicateGrpcMessage,
    UnsupportedStatusDetails,
    IncompleteMessages,
    GrpcStatus { code: u32, message: Option<String> },
    H2Reset(u32),
    Transport(io::ErrorKind),
    RpcDeadline,
    Cancelled,
}

impl fmt::Display for ResponseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "gRPC response error: {self:?}")
    }
}

impl std::error::Error for ResponseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            _ => None,
        }
    }
}

impl From<WireError> for ResponseError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Client response state only. A server's request `END_STREAM` needs no status.
/// The stream owner keeps valid queued data separately and drains it before
/// presenting the terminal error saved here.
pub struct ResponseState {
    mode: GrpcMode,
    policy: StatusPolicy,
    headers_seen: bool,
    ended: bool,
    status: Option<(u32, Option<String>)>,
    failure: Option<ResponseError>,
}

impl ResponseState {
    #[must_use]
    pub fn new(mode: GrpcMode, policy: StatusPolicy) -> Self {
        Self {
            mode,
            policy,
            headers_seen: false,
            ended: false,
            status: None,
            failure: None,
        }
    }

    /// A reset, I/O failure, cancellation, timeout or codec error is sticky.
    /// In particular it cannot subsequently become a legacy compatible EOF.
    pub fn record_failure(&mut self, error: ResponseError) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
    }

    fn remember(&mut self, result: Result<(), ResponseError>) -> Result<(), ResponseError> {
        if let Err(error) = &result {
            self.record_failure(error.clone());
        }
        result
    }

    /// # Errors
    ///
    /// Returns `ResponseError` if validation, state transition, or transport execution fails.
    pub fn on_headers(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        end_stream: bool,
    ) -> Result<(), ResponseError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = self.on_headers_inner(status, headers, end_stream);
        self.remember(result)
    }

    fn on_headers_inner(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        end_stream: bool,
    ) -> Result<(), ResponseError> {
        if self.headers_seen {
            return Err(ResponseError::HeadersAlreadyReceived);
        }
        self.headers_seen = true;
        if status != StatusCode::OK {
            return Err(ResponseError::HttpStatus(status.as_u16()));
        }
        validate_grpc_headers(headers)?;
        let grpc_status = parse_status(headers)?;
        if grpc_status.is_some() && !end_stream {
            return Err(ResponseError::StatusBeforeEndStream);
        }
        self.status = grpc_status;
        self.ended = end_stream;
        Ok(())
    }

    /// H2 exposes this only after a final HEADERS block with `END_STREAM`.
    ///
    /// # Errors
    ///
    /// Returns `ResponseError` if validation, state transition, or transport execution fails.
    pub fn on_trailers(&mut self, trailers: &HeaderMap) -> Result<(), ResponseError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = self.on_trailers_inner(trailers);
        self.remember(result)
    }

    fn on_trailers_inner(&mut self, trailers: &HeaderMap) -> Result<(), ResponseError> {
        if !self.headers_seen {
            return Err(ResponseError::MissingResponseHeaders);
        }
        if self.ended {
            return Err(ResponseError::UnexpectedTrailers);
        }
        validate_metadata_size(trailers)?;
        if trailers.contains_key(CONTENT_TYPE) {
            validate_content_type(trailers)?;
        }
        validate_encoding(trailers)?;
        self.status = parse_status(trailers)?;
        self.ended = true;
        Ok(())
    }

    /// Call only after the H2 owner has observed normal `END_STREAM`, and after
    /// it has drained all input through `MessageDecoder::finish`. A body EOF
    /// with no trailers is exactly where an explicit Tun legacy policy applies.
    ///
    /// # Errors
    ///
    /// Returns `ResponseError` if validation, state transition, or transport execution fails.
    pub fn finish_normal(
        &mut self,
        messages_complete: bool,
    ) -> Result<ResponseCompletion, ResponseError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = if !messages_complete {
            Err(ResponseError::IncompleteMessages)
        } else if !self.headers_seen {
            Err(ResponseError::MissingResponseHeaders)
        } else {
            self.ended = true;
            match &self.status {
                Some((0, _)) => Ok(ResponseCompletion::GrpcOk),
                Some((code, message)) => Err(ResponseError::GrpcStatus {
                    code: *code,
                    message: message.clone(),
                }),
                None if self.mode == GrpcMode::Tun
                    && self.policy == StatusPolicy::TunLegacyMissingStatus =>
                {
                    Ok(ResponseCompletion::LegacyMissingStatus)
                }
                None => Err(ResponseError::MissingGrpcStatus),
            }
        };
        if let Err(error) = &result {
            self.record_failure(error.clone());
        }
        result
    }
}

/// Validate the initial request/response metadata for the protobuf-only,
/// uncompressed tunnel. Accept-encoding is an offer, not a selected encoding;
/// this implementation advertises/selects identity and rejects other selections.
///
/// # Errors
///
/// Returns `ResponseError` if validation, state transition, or transport execution fails.
pub fn validate_grpc_headers(headers: &HeaderMap) -> Result<(), ResponseError> {
    validate_metadata_size(headers)?;
    validate_content_type(headers)?;
    validate_encoding(headers)
}

fn validate_metadata_size(headers: &HeaderMap) -> Result<(), ResponseError> {
    let mut size = 0usize;
    for (name, value) in headers {
        size = size
            .checked_add(name.as_str().len())
            .and_then(|size| size.checked_add(value.as_bytes().len()))
            .and_then(|size| size.checked_add(32))
            .ok_or(ResponseError::MetadataTooLarge)?;
        if size > MAX_METADATA_BYTES {
            return Err(ResponseError::MetadataTooLarge);
        }
    }
    Ok(())
}

fn validate_content_type(headers: &HeaderMap) -> Result<(), ResponseError> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let value = values.next().ok_or(ResponseError::InvalidContentType)?;
    if values.next().is_some() {
        return Err(ResponseError::InvalidContentType);
    }
    let value = value
        .to_str()
        .map_err(|_| ResponseError::InvalidContentType)?;
    let media_type = value.split(';').next().unwrap_or_default().trim();
    if media_type.eq_ignore_ascii_case("application/grpc")
        || media_type.eq_ignore_ascii_case("application/grpc+proto")
    {
        Ok(())
    } else {
        Err(ResponseError::InvalidContentType)
    }
}

fn validate_encoding(headers: &HeaderMap) -> Result<(), ResponseError> {
    let mut values = headers.get_all("grpc-encoding").iter();
    if let Some(value) = values.next()
        && (values.next().is_some() || value.as_bytes() != b"identity")
    {
        return Err(ResponseError::UnsupportedEncoding);
    }
    Ok(())
}

fn parse_status(headers: &HeaderMap) -> Result<Option<(u32, Option<String>)>, ResponseError> {
    // Rich google.rpc.Status metadata is outside this byte-tunnel API. Reject
    // it explicitly rather than ignoring a possibly contradictory status code.
    if headers.contains_key("grpc-status-details-bin") {
        return Err(ResponseError::UnsupportedStatusDetails);
    }
    let mut status = None;
    for value in &headers.get_all("grpc-status") {
        let value = value.as_bytes();
        if value.is_empty()
            || value.len() > 10
            || (value.len() > 1 && value.first() == Some(&b'0'))
            || !value.iter().all(u8::is_ascii_digit)
        {
            return Err(ResponseError::MalformedGrpcStatus);
        }
        let code = value.iter().try_fold(0u32, |total, digit| {
            total
                .checked_mul(10)
                .and_then(|total| total.checked_add(u32::from(digit - b'0')))
                .ok_or(ResponseError::MalformedGrpcStatus)
        })?;
        if let Some(first) = status {
            return Err(if first == code {
                ResponseError::DuplicateGrpcStatus
            } else {
                ResponseError::ConflictingGrpcStatus {
                    first,
                    second: code,
                }
            });
        }
        status = Some(code);
    }
    let mut messages = headers.get_all("grpc-message").iter();
    let message = messages
        .next()
        .map(|value| decode_message(value.as_bytes()));
    if messages.next().is_some() {
        return Err(ResponseError::DuplicateGrpcMessage);
    }
    Ok(status.map(|code| (code, message)))
}

fn decode_message(raw: &[u8]) -> String {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut offset = 0;
    while let Some(&byte) = raw.get(offset) {
        if byte == b'%'
            && let (Some(&hi), Some(&lo)) = (raw.get(offset + 1), raw.get(offset + 2))
            && let (Some(high), Some(low)) = (hex(hi), hex(lo))
        {
            decoded.push((high << 4) | low);
            offset += 3;
            continue;
        }
        decoded.push(byte);
        offset += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
