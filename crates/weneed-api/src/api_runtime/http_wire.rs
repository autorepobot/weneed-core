// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Strict HTTP/1.1 request decoder (including RFC 6455 Upgrade) and response encoder
//! without `serde_json` or smuggling ambiguities.
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(super) const MAX_HEADERS: usize = 128;
pub(super) const DEFAULT_MAX_BODY_BYTES: usize = 128 * 1024;
pub(super) const RELOAD_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;

#[cfg(test)]
mod response_lengths;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

pub(super) struct ParsedHttpRequest {
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub keep_alive: bool,
    pub is_ws_upgrade: bool,
    pub ws_key: Option<String>,
}

fn parse_request_head(
    head_slice: &[u8],
) -> Result<(Method, String, Option<String>, bool, HeaderMap), StatusCode> {
    let head_str = std::str::from_utf8(head_slice).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(StatusCode::BAD_REQUEST)?;
    if req_line.contains('\n') || req_line.contains('\r') {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut parts = req_line.split(' ');
    let method_str = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let target = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let version = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    if parts.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let method = Method::from_bytes(method_str.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    };
    if !target.starts_with('/')
        || target.contains('#')
        || target.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (target.to_owned(), None),
    };

    let mut headers = HeaderMap::new();
    let mut count = 0usize;
    for line in lines {
        if line.contains('\n') || line.contains('\r') || line.starts_with([' ', '\t']) {
            return Err(StatusCode::BAD_REQUEST);
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let (name_raw, value_raw) = line.split_once(':').ok_or(StatusCode::BAD_REQUEST)?;
        if name_raw.is_empty() || name_raw.bytes().any(|b| b <= b' ' || b == b':' || b >= 0x7f) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let value_trimmed = value_raw.trim_matches(|c| c == ' ' || c == '\t');
        let name =
            HeaderName::from_bytes(name_raw.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let value = HeaderValue::from_bytes(value_trimmed.as_bytes())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        headers.append(name, value);
    }
    Ok((method, path, query, is_http11, headers))
}

fn parse_ws_upgrade_headers(
    method: &Method,
    is_http11: bool,
    has_conn_upgrade: bool,
    framing: BodyFraming,
    headers: &HeaderMap,
) -> Result<(bool, Option<String>), StatusCode> {
    let mut upgrade_iter = headers.get_all(UPGRADE).iter();
    let Some(up_hdr) = upgrade_iter.next() else {
        return Ok((false, None));
    };
    if upgrade_iter.next().is_some()
        || *method != Method::GET
        || !is_http11
        || !has_conn_upgrade
        || !matches!(framing, BodyFraming::None | BodyFraming::ContentLength(0))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let up_str = up_hdr.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !up_str.eq_ignore_ascii_case("websocket") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut ver_iter = headers.get_all("sec-websocket-version").iter();
    let Some(ver_hdr) = ver_iter.next() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if ver_iter.next().is_some() || ver_hdr.to_str().ok() != Some("13") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut key_iter = headers.get_all("sec-websocket-key").iter();
    let Some(key_hdr) = key_iter.next() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if key_iter.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key_str = key_hdr.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    let decoded = Base64::decode_vec(key_str).map_err(|_| StatusCode::BAD_REQUEST)?;
    if decoded.len() != 16 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((true, Some(key_str.to_owned())))
}

pub(super) async fn read_http_request<T: AsyncRead + Unpin>(
    io: &mut T,
    timeout: Duration,
    prebuf: &mut Vec<u8>,
) -> Result<Option<ParsedHttpRequest>, StatusCode> {
    let head_end = loop {
        if let Some(pos) = prebuf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if prebuf.len() >= MAX_HEAD_BYTES {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let mut chunk = [0u8; 4096];
        let read_res = tokio::time::timeout(timeout, io.read(&mut chunk))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?;
        let n = read_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            if prebuf.is_empty() {
                return Ok(None);
            }
            return Err(StatusCode::BAD_REQUEST);
        }
        let received = chunk.get(..n).ok_or(StatusCode::BAD_REQUEST)?;
        prebuf.extend_from_slice(received);
    };

    if head_end > MAX_HEAD_BYTES {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let head_slice = prebuf.get(..head_end).ok_or(StatusCode::BAD_REQUEST)?;
    let (method, path, query, is_http11, headers) = parse_request_head(head_slice)?;

    let consumed = head_end.saturating_add(4);
    prebuf.drain(..consumed.min(prebuf.len()));

    let host_count = headers.get_all(HOST).iter().count();
    if host_count > 1 || (is_http11 && host_count == 0) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let max_body = if path == "/api/v1/reload" {
        RELOAD_MAX_BODY_BYTES
    } else {
        DEFAULT_MAX_BODY_BYTES
    };
    let framing = parse_body_framing(&headers, max_body, is_http11)?;

    let mut has_conn_upgrade = false;
    let mut has_conn_close = false;
    let mut has_conn_keep_alive = false;
    for val in headers.get_all(CONNECTION) {
        let text = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        for tok in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if tok.eq_ignore_ascii_case("upgrade") {
                has_conn_upgrade = true;
            } else if tok.eq_ignore_ascii_case("close") {
                has_conn_close = true;
            } else if tok.eq_ignore_ascii_case("keep-alive") {
                has_conn_keep_alive = true;
            }
        }
    }

    let (is_ws_upgrade, ws_key) =
        parse_ws_upgrade_headers(&method, is_http11, has_conn_upgrade, framing, &headers)?;

    let body = match framing {
        BodyFraming::None => Vec::new(),
        BodyFraming::ContentLength(len) => read_exact_body(io, prebuf, len, timeout).await?,
        BodyFraming::Chunked => read_chunked_body(io, prebuf, max_body, timeout).await?,
    };

    let keep_alive = !is_ws_upgrade
        && if is_http11 {
            !has_conn_close
        } else {
            has_conn_keep_alive && !has_conn_close
        };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
        keep_alive,
        is_ws_upgrade,
        ws_key,
    }))
}

fn parse_body_framing(
    headers: &HeaderMap,
    max_body: usize,
    is_http11: bool,
) -> Result<BodyFraming, StatusCode> {
    let mut te_iter = headers.get_all(TRANSFER_ENCODING).iter();
    let first_te = te_iter.next();
    let extra_te = te_iter.next().is_some();
    let has_cl = headers.get_all(CONTENT_LENGTH).iter().next().is_some();
    if first_te.is_some() && has_cl {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(te_hdr) = first_te {
        if !is_http11 || extra_te {
            return Err(StatusCode::BAD_REQUEST);
        }
        let te = te_hdr.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        if !te.trim().eq_ignore_ascii_case("chunked") {
            return Err(StatusCode::NOT_IMPLEMENTED);
        }
        return Ok(BodyFraming::Chunked);
    }
    if has_cl {
        let mut expected: Option<usize> = None;
        for val in headers.get_all(CONTENT_LENGTH) {
            let s = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?.trim();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let len = s
                .parse::<usize>()
                .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            if len > max_body {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            if let Some(prev) = expected
                && prev != len
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            expected = Some(len);
        }
        return Ok(BodyFraming::ContentLength(expected.unwrap_or(0)));
    }
    Ok(BodyFraming::None)
}

async fn read_exact_body<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    len: usize,
    timeout: Duration,
) -> Result<Vec<u8>, StatusCode> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut body = Vec::with_capacity(len);
    let take_pre = prebuf.len().min(len);
    if let Some(prefix) = prebuf.get(..take_pre)
        && !prefix.is_empty()
    {
        body.extend_from_slice(prefix);
        prebuf.drain(..take_pre);
    }
    if body.len() < len {
        let start = body.len();
        body.resize(len, 0);
        let tail = body.get_mut(start..).ok_or(StatusCode::BAD_REQUEST)?;
        tokio::time::timeout(timeout, io.read_exact(tail))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    Ok(body)
}

async fn read_chunked_body<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    max_body: usize,
    timeout: Duration,
) -> Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    loop {
        let line_bytes = read_crlf_line(io, prebuf, MAX_CHUNK_LINE_BYTES, timeout).await?;
        let line_str = std::str::from_utf8(&line_bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        if chunk_len == 0 {
            loop {
                let trailer = read_crlf_line(io, prebuf, MAX_CHUNK_LINE_BYTES, timeout).await?;
                if trailer.is_empty() {
                    return Ok(out);
                }
            }
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let chunk_data = read_exact_body(io, prebuf, chunk_len, timeout).await?;
        out.extend_from_slice(&chunk_data);
        let crlf = read_exact_body(io, prebuf, 2, timeout).await?;
        if crlf != b"\r\n" {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
}

async fn read_crlf_line<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>, StatusCode> {
    loop {
        if let Some(pos) = prebuf.windows(2).position(|w| w == b"\r\n") {
            let line = prebuf.get(..pos).ok_or(StatusCode::BAD_REQUEST)?.to_vec();
            let drain_end = pos.saturating_add(2).min(prebuf.len());
            prebuf.drain(..drain_end);
            return Ok(line);
        }
        if prebuf.len() >= limit {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(timeout, io.read(&mut buf))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let received = buf.get(..n).ok_or(StatusCode::BAD_REQUEST)?;
        prebuf.extend_from_slice(received);
    }
}

pub(super) async fn write_http_response<T: AsyncWrite + Unpin>(
    io: &mut T,
    status: StatusCode,
    content_type: Option<&str>,
    extra_headers: &[(String, String)],
    body: &[u8],
    keep_alive: bool,
    is_head: bool,
) -> io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("Status");
    let mut head = String::with_capacity(256);
    let _ = write!(&mut head, "HTTP/1.1 {} {reason}\r\n", status.as_u16());
    if let Some(ct) = content_type {
        let _ = write!(&mut head, "Content-Type: {ct}\r\n");
    }
    // A 304 has no selected representation length in this API. A HEAD
    // response does have the corresponding GET representation in body.
    let has_content = !status.is_informational()
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    if has_content {
        write!(&mut head, "Content-Length: {}\r\n", body.len()).map_err(io::Error::other)?;
    }
    head.push_str(if keep_alive {
        "Connection: keep-alive\r\n"
    } else {
        "Connection: close\r\n"
    });
    head.push_str("Cache-Control: no-store\r\n");
    for (name, value) in extra_headers {
        let _ = write!(&mut head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    io.write_all(head.as_bytes()).await?;
    if has_content && !is_head && !body.is_empty() {
        io.write_all(body).await?;
    }
    io.flush().await
}

pub(super) async fn write_streaming_headers<T: AsyncWrite + Unpin>(
    io: &mut T,
    content_type: &str,
    chunked: bool,
    extra_headers: &[(String, String)],
) -> io::Result<()> {
    let mut head = String::with_capacity(256);
    head.push_str("HTTP/1.1 200 OK\r\n");
    let _ = write!(&mut head, "Content-Type: {content_type}\r\n");
    head.push_str("Cache-Control: no-cache, no-store\r\n");
    if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
    }
    head.push_str("Connection: close\r\n");
    for (name, value) in extra_headers {
        let _ = write!(&mut head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    io.write_all(head.as_bytes()).await?;
    io.flush().await
}

pub(super) async fn write_http_chunk<T: AsyncWrite + Unpin>(
    io: &mut T,
    data: &[u8],
) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", data.len());
    io.write_all(header.as_bytes()).await?;
    io.write_all(data).await?;
    io.write_all(b"\r\n").await?;
    io.flush().await
}

/// Decodes RFC 3986 `%XX` sequences while preserving literal `+`.
pub(super) fn percent_decode(raw: &str) -> Result<String, ()> {
    let mut out = Vec::with_capacity(raw.len());
    let mut iter = raw.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let hi = hex_val(iter.next().ok_or(())?)?;
            let lo = hex_val(iter.next().ok_or(())?)?;
            out.push((hi << 4) | lo);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

const fn hex_val(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

pub(super) fn has_query_param(query: Option<&str>, target_key: &str) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let k = pair.split_once('=').map_or(pair, |(k, _)| k);
        k == target_key
    })
}

pub(super) fn query_param(query: Option<&str>, target_key: &str) -> Option<Result<String, ()>> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == target_key {
            return Some(percent_decode(v));
        }
    }
    None
}

/// Validates loopback `Host` (`127.0.0.1`, `[::1]`, or `localhost`, optional matching `:port`) to defeat DNS rebinding.
pub(super) fn validate_loopback_host(host_header: Option<&str>, listen_port: u16) -> Result<(), StatusCode> {
    let raw = host_header.ok_or(StatusCode::FORBIDDEN)?.trim();
    if raw.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let (host, port) = if let Some(after_open) = raw.strip_prefix('[') {
        let (ip_str, rest) = after_open.split_once(']').ok_or(StatusCode::FORBIDDEN)?;
        let port = if rest.is_empty() {
            None
        } else if let Some(p_str) = rest.strip_prefix(':') {
            Some(p_str.parse::<u16>().ok().filter(|&p| p >= 1).ok_or(StatusCode::FORBIDDEN)?)
        } else {
            return Err(StatusCode::FORBIDDEN);
        };
        if !ip_str.eq_ignore_ascii_case("::1") && ip_str != "0:0:0:0:0:0:0:1" {
            let parsed = ip_str.parse::<Ipv6Addr>().map_err(|_| StatusCode::FORBIDDEN)?;
            if parsed != Ipv6Addr::LOCALHOST {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        ("[::1]", port)
    } else if let Some((h, p_str)) = raw.rsplit_once(':') {
        if raw.matches(':').count() > 1 {
            return Err(StatusCode::FORBIDDEN);
        }
        let p = p_str.parse::<u16>().ok().filter(|&p| p >= 1).ok_or(StatusCode::FORBIDDEN)?;
        (h, Some(p))
    } else {
        (raw, None)
    };
    let host_ok = host == "127.0.0.1"
        || host == "[::1]"
        || host.eq_ignore_ascii_case("localhost");
    if !host_ok || port.is_some_and(|p| p != listen_port) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// Normalizes an HTTP `Origin` header (`scheme://host[:port]`); rejects `"null"`, paths, userinfo, or fragments.
pub(super) fn normalize_header_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.eq_ignore_ascii_case("null")
        || raw.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return None;
    }
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else {
        return None;
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let host_port = if let Some(after_open) = rest.strip_prefix('[') {
        let (ip_text, tail) = after_open.split_once(']')?;
        let ip = ip_text.parse::<Ipv6Addr>().ok()?.to_canonical();
        let host = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        if tail.is_empty() {
            host
        } else {
            let p_str = tail.strip_prefix(':')?;
            let port = p_str.parse::<u16>().ok().filter(|&p| p >= 1)?;
            format!("{host}:{port}")
        }
    } else if let Some((h, p_str)) = rest.rsplit_once(':') {
        if rest.matches(':').count() > 1 || h.is_empty() {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|&p| p >= 1)?;
        let norm_h = normalize_origin_host(h)?;
        format!("{norm_h}:{port}")
    } else {
        normalize_origin_host(rest)?
    };
    Some(format!("{scheme}://{host_port}"))
}

fn normalize_origin_host(host: &str) -> Option<String> {
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(match ip.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        });
    }
    Some(host.to_ascii_lowercase())
}

pub(super) fn header_matches_origin(
    normalized_origin: &str,
    host_header: Option<&str>,
    is_tls: bool,
) -> bool {
    let Some(host_raw) = host_header else {
        return false;
    };
    let scheme = if is_tls { "https" } else { "http" };
    let candidate = format!("{scheme}://{}", host_raw.trim());
    normalize_header_origin(&candidate).as_deref() == Some(normalized_origin)
}

#[cfg(test)]
mod ws_version_singleton_header_tests {
    use super::*;

    fn ws_upgrade_headers(versions: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        headers.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        for &version in versions {
            headers.append("sec-websocket-version", HeaderValue::from_static(version));
        }
        headers
    }

    fn version_upgrade_result(headers: &HeaderMap) -> Result<(bool, Option<String>), StatusCode> {
        parse_ws_upgrade_headers(&Method::GET, true, true, BodyFraming::None, headers)
    }

    #[test]
    fn websocket_version_header_must_not_repeat_in_request() {
        let duplicate_same = ws_upgrade_headers(&["13", "13"]);
        assert!(
            version_upgrade_result(&duplicate_same).is_err(),
            "websocket-version-header-must-not-repeat-in-request"
        );
        let duplicate_mixed = ws_upgrade_headers(&["13", "8"]);
        assert!(
            version_upgrade_result(&duplicate_mixed).is_err(),
            "websocket-version-header-must-not-repeat-in-request"
        );
    }

    #[test]
    fn single_websocket_version_and_invalid_controls_hold() {
        let single_valid = ws_upgrade_headers(&["13"]);
        assert_eq!(
            version_upgrade_result(&single_valid),
            Ok((true, Some(String::from("dGhlIHNhbXBsZSBub25jZQ==")))),
            "valid single version handshake must succeed"
        );

        let comma_list = ws_upgrade_headers(&["13, 13"]);
        assert!(
            version_upgrade_result(&comma_list).is_err(),
            "comma-separated version list must stay rejected"
        );

        let missing_ver = ws_upgrade_headers(&[]);
        assert!(
            version_upgrade_result(&missing_ver).is_err(),
            "missing Sec-WebSocket-Version must stay rejected"
        );

        let wrong_ver = ws_upgrade_headers(&["12"]);
        assert!(
            version_upgrade_result(&wrong_ver).is_err(),
            "version 12 must stay rejected"
        );

        let leading_zero_ver = ws_upgrade_headers(&["013"]);
        assert!(
            version_upgrade_result(&leading_zero_ver).is_err(),
            "leading-zero version 013 must stay rejected"
        );

        let mut dup_key = ws_upgrade_headers(&["13"]);
        dup_key.append(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        assert!(
            version_upgrade_result(&dup_key).is_err(),
            "duplicate Sec-WebSocket-Key must stay rejected"
        );

        let mut no_upgrade = HeaderMap::new();
        no_upgrade.insert("sec-websocket-version", HeaderValue::from_static("13"));
        assert_eq!(
            version_upgrade_result(&no_upgrade),
            Ok((false, None)),
            "request without Upgrade header stays non-WebSocket"
        );
    }
}
