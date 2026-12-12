// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Loopback interop contract (request/response shape shared with the quic-go peer).
//!
//! Constants and builder/verifier functions here define the Batch D bidirectional
//! quic-go interop contract matching the frozen Go peer `main.go`: POST `/interop`,
//! authority `localhost:port`, `content-type: application/octet-stream`,
//! `x-interop-version: 1`, 26-byte request body, 27-byte response body, status 200.

use http::{HeaderMap, Method, Request, Response, StatusCode};

use crate::error::{H3Error, protocol_violation};

/// Interop request path.
pub const REQUEST_PATH: &str = "/interop";
/// Interop TLS server name.
pub const SERVER_NAME: &str = "localhost";
/// 26-byte request body (frozen byte string).
pub const REQUEST_BODY: &[u8] = b"phase6-quinn-h3-request-v1";
/// 27-byte response body (frozen byte string).
pub const RESPONSE_BODY: &[u8] = b"phase6-quinn-h3-response-v1";
/// Interop marker header name.
pub const MARKER_HEADER: &str = "x-interop-version";
/// Interop marker header value.
pub const MARKER_VALUE: &str = "1";
/// Interop content-type value.
pub const CONTENT_TYPE_VALUE: &str = "application/octet-stream";

/// Builds the interop POST request (`/interop` plus the two contract headers).
///
/// # Errors
///
/// Returns an error if `http` request construction fails (e.g., invalid authority characters).
pub fn interop_request(authority: &str) -> Result<Request<()>, H3Error> {
    Ok(Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{REQUEST_PATH}"))
        .header("content-type", CONTENT_TYPE_VALUE)
        .header(MARKER_HEADER, MARKER_VALUE)
        .body(())?)
}

/// Builds the interop 200 response (with the two contract headers).
///
/// # Errors
///
/// Returns an error if `http` response construction fails.
pub fn interop_response() -> Result<Response<()>, H3Error> {
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", CONTENT_TYPE_VALUE)
        .header(MARKER_HEADER, MARKER_VALUE)
        .body(())?)
}

/// Validates that the server-received request head matches the interop contract (method/URI/headers).
///
/// # Errors
///
/// Returns a protocol violation if any field does not match.
pub fn verify_request_head(request: &Request<()>, expected_authority: &str) -> Result<(), H3Error> {
    if request.method() != Method::POST {
        return Err(protocol_violation("request method is not POST"));
    }
    let expected_uri: http::Uri = format!("https://{expected_authority}{REQUEST_PATH}")
        .parse()
        .map_err(|_| protocol_violation("expected authority is not a valid URI authority"))?;
    if request.uri() != &expected_uri {
        return Err(protocol_violation("request URI mismatch"));
    }
    verify_contract_headers(request.headers())
}

/// Validates the response status and contract headers (200 plus the two contract headers).
///
/// # Errors
///
/// Returns a protocol violation if status is not 200 or either header is missing/mismatched.
pub fn verify_response_head(status: StatusCode, headers: &HeaderMap) -> Result<(), H3Error> {
    if status != StatusCode::OK {
        return Err(protocol_violation("response status is not 200"));
    }
    verify_contract_headers(headers)
}

fn verify_contract_headers(headers: &HeaderMap) -> Result<(), H3Error> {
    if headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some(CONTENT_TYPE_VALUE)
    {
        return Err(protocol_violation("content-type mismatch"));
    }
    if headers
        .get(MARKER_HEADER)
        .and_then(|value| value.to_str().ok())
        != Some(MARKER_VALUE)
    {
        return Err(protocol_violation("interop marker is missing"));
    }
    Ok(())
}
