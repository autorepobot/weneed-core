// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Encode materialized XHTTP packet requests for HTTP/1, HTTP/2 and HTTP/3.

use std::sync::Arc;
use std::time::Duration;

use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderName, HeaderValue, RANGE,
    TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use http::{Method, Request, Uri, Version};

use weneed_stream_transport::http1::{
    H1CodecError, H1CodecLimits, H1EncodedRequest, H1Header, H1RequestToEncode, encode_h1_request,
};
use crate::{PacketMaterializedHeader, PacketRequestBuildError};

const GO_H2_DEFAULT_USER_AGENT: &str = "Go-http-client/2.0";

/// # Errors
///
/// Returns `H1CodecError` if validation, state transition, or transport execution fails.
pub fn encode_h1_packet(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    authority: &str,
    limits: H1CodecLimits,
) -> Result<H1EncodedRequest, H1CodecError> {
    let field_count = parts.headers().iter().try_fold(0_usize, |count, header| {
        count.checked_add(header.values().len())
    });
    let Some(field_count) = field_count else {
        return Err(H1CodecError::TooManyHeaders);
    };
    if field_count > limits.max_headers() {
        return Err(H1CodecError::TooManyHeaders);
    }
    let mut headers = Vec::new();
    headers
        .try_reserve(field_count)
        .map_err(|_| H1CodecError::AllocationFailed)?;
    for field in parts.headers() {
        for value in field.values() {
            headers.push(H1Header::new(field.name(), value.clone())?);
        }
    }
    let body = parts.body().map_or(&[][..], |body| body.as_ref());
    if u64::try_from(body.len()).ok() != Some(parts.content_length()) {
        return Err(H1CodecError::BodyLengthMismatch);
    }
    encode_h1_request(
        H1RequestToEncode::new(
            parts.method(),
            parts.request_target(),
            authority,
            &headers,
            body,
        ),
        limits,
    )
}

/// Locally staged request: concrete HTTP request plus body and the packet
/// plan's per-attempt deadlines. Shared with the H3 sink binding,
/// which stages the identical request shape at HTTP/3.
pub struct PreparedRequest {
    pub request: Request<()>,
    pub body: Option<Arc<[u8]>>,
    pub write_timeout: Duration,
    pub response_timeout: Duration,
}

/// # Errors
///
/// Returns a build error if the HTTP method, URI, or headers cannot be encoded.
pub fn prepare_native_packet(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    version: Version,
    payload_bytes: usize,
) -> Result<PreparedRequest, PacketRequestBuildError> {
    let policy = weneed_transport_core::PacketRetryPolicy::standard();
    Ok(PreparedRequest {
        request: prepare_request_head(parts, version)?,
        body: parts.body().cloned(),
        write_timeout: policy.write_timeout(payload_bytes),
        response_timeout: policy.response_timeout(),
    })
}

pub(crate) fn prepare_request_head(
    parts: &crate::xhttp_packet_materialize::PacketRequestParts,
    version: Version,
) -> Result<Request<()>, PacketRequestBuildError> {
    let method = Method::from_bytes(parts.method().as_bytes())
        .map_err(|_| PacketRequestBuildError::InvalidMethod)?;
    let uri = parts
        .absolute_uri()
        .parse::<Uri>()
        .map_err(|_| PacketRequestBuildError::InvalidRequestPlan)?;
    let mut concrete = Request::builder()
        .method(method.clone())
        .uri(uri)
        .version(version)
        .body(())
        .map_err(|_| PacketRequestBuildError::InvalidRequestPlan)?;
    normalize_headers(
        concrete.headers_mut(),
        &method,
        parts.headers(),
        parts.content_length(),
    )?;

    Ok(concrete)
}

pub fn request_fits_header_budget(
    request: &Request<()>,
    configured: weneed_config_adapter::NativeXhttpHeaderLimits,
    peer: Option<u64>,
) -> bool {
    if !crate::xhttp_h2_request_envelope::request_head_within_limit(
        request, configured.application as usize, None,
    ) {
        return false;
    }
    let size = |name: &str, value_bytes: usize| name.len() as u64 + value_bytes as u64 + 32;
    let uri = request.uri();
    let pseudo_fields = [
        (":method", Some(request.method().as_str())),
        (":scheme", uri.scheme_str()),
        (":authority", uri.authority().map(http::uri::Authority::as_str)),
        (":path", uri.path_and_query().map(http::uri::PathAndQuery::as_str)),
    ];
    let pseudo_bytes = pseudo_fields.into_iter()
        .filter_map(|(name, value)| value.map(|value| size(name, value.len())))
        .fold(0u64, u64::saturating_add);
    let total = request.headers().iter().fold(pseudo_bytes, |total, (name, value)| {
        total.saturating_add(size(name.as_str(), value.as_bytes().len()))
    });
    total <= peer.unwrap_or(u64::MAX).min(u64::from(configured.protocol))
}

fn normalize_headers(
    target: &mut http::HeaderMap,
    method: &Method,
    fields: &[PacketMaterializedHeader],
    content_length: u64,
) -> Result<(), PacketRequestBuildError> {
    let mut state = HeaderNormalizationState::default();
    for field in fields {
        append_normalized_header(target, &mut state, field.name(), field.values())?;
    }
    finish_normalized_headers(target, method, content_length, &state)
}

#[derive(Default)]
pub(crate) struct HeaderNormalizationState {
    saw_user_agent: bool,
    saw_accept_encoding: bool,
    saw_range: bool,
}

pub(crate) fn append_normalized_header(
    target: &mut http::HeaderMap,
    state: &mut HeaderNormalizationState,
    name: &str,
    values: &[Vec<u8>],
) -> Result<(), PacketRequestBuildError> {
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| PacketRequestBuildError::InvalidHeaderName)?;
    if header_name == HOST || header_name == CONTENT_LENGTH {
        return Ok(());
    }
    if header_name == CONNECTION {
        validate_single_folded_optional_token(values, &[b"close", b"keep-alive"])?;
        return Ok(());
    }
    if header_name == TRANSFER_ENCODING {
        validate_single_exact_optional_token(values, b"chunked")?;
        return Ok(());
    }
    if header_name == UPGRADE {
        validate_first_exact_optional_token(values, b"chunked")?;
        return Ok(());
    }
    if header_name
        .as_str()
        .eq_ignore_ascii_case("proxy-connection")
        || header_name.as_str().eq_ignore_ascii_case("keep-alive")
    {
        return Ok(());
    }
    if header_name == USER_AGENT {
        state.saw_user_agent = true;
        if let Some(value) = values.first().filter(|value| !value.is_empty()) {
            target.insert(header_name, header_value(value)?);
        }
        return Ok(());
    }
    if header_name == COOKIE {
        for value in values {
            append_cookie_fields(target, &header_name, value)?;
        }
        return Ok(());
    }
    state.saw_accept_encoding |= header_name == ACCEPT_ENCODING;
    state.saw_range |= header_name == RANGE;
    for value in values {
        target.append(header_name.clone(), header_value(value)?);
    }
    Ok(())
}

pub(crate) fn finish_normalized_headers(
    target: &mut http::HeaderMap,
    method: &Method,
    content_length: u64,
    state: &HeaderNormalizationState,
) -> Result<(), PacketRequestBuildError> {
    if should_send_content_length(method, content_length) {
        target.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&content_length.to_string())
                .map_err(|_| PacketRequestBuildError::InvalidHeaderValue)?,
        );
    }
    if !state.saw_accept_encoding && !state.saw_range && method != Method::HEAD {
        target.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if !state.saw_user_agent {
        target.insert(
            USER_AGENT,
            HeaderValue::from_static(GO_H2_DEFAULT_USER_AGENT),
        );
    }
    Ok(())
}

fn validate_single_folded_optional_token(
    values: &[Vec<u8>],
    allowed: &[&[u8]],
) -> Result<(), PacketRequestBuildError> {
    if values.len() > 1 {
        return Err(PacketRequestBuildError::InvalidHeaderValue);
    }
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty()
        || allowed
            .iter()
            .any(|allowed| value.as_slice().eq_ignore_ascii_case(allowed))
    {
        return Ok(());
    }
    Err(PacketRequestBuildError::InvalidHeaderValue)
}

fn validate_single_exact_optional_token(
    values: &[Vec<u8>],
    allowed: &[u8],
) -> Result<(), PacketRequestBuildError> {
    if values.len() > 1 {
        return Err(PacketRequestBuildError::InvalidHeaderValue);
    }
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty() || value.as_slice() == allowed {
        return Ok(());
    }
    Err(PacketRequestBuildError::InvalidHeaderValue)
}

fn validate_first_exact_optional_token(
    values: &[Vec<u8>],
    allowed: &[u8],
) -> Result<(), PacketRequestBuildError> {
    let Some(value) = values.first() else {
        return Ok(());
    };
    if value.is_empty() || value.as_slice() == allowed {
        return Ok(());
    }
    Err(PacketRequestBuildError::InvalidHeaderValue)
}

fn header_value(value: &[u8]) -> Result<HeaderValue, PacketRequestBuildError> {
    HeaderValue::from_bytes(value).map_err(|_| PacketRequestBuildError::InvalidHeaderValue)
}

fn append_cookie_fields(
    target: &mut http::HeaderMap,
    name: &HeaderName,
    mut value: &[u8],
) -> Result<(), PacketRequestBuildError> {
    while let Some(index) = value.iter().position(|byte| *byte == b';') {
        let Some((field, rest)) = value.split_at_checked(index) else {
            break;
        };
        target.append(name.clone(), header_value(field)?);
        value = rest.get(1..).unwrap_or(&[]);
        while let Some(stripped) = value.strip_prefix(b" ") {
            value = stripped;
        }
    }
    if !value.is_empty() {
        target.append(name.clone(), header_value(value)?);
    }
    Ok(())
}

fn should_send_content_length(method: &Method, content_length: u64) -> bool {
    content_length > 0
        || (content_length == 0 && matches!(method.as_str(), "POST" | "PUT" | "PATCH"))
}

#[cfg(test)]
#[path = "unit_tests/xhttp_packet_encode_tests.rs"]
mod tests;
