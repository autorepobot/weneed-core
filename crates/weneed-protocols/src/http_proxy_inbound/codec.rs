// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use crate::native_socks_relay::AsyncPolicyMonitor;
use crate::native_socks_transport::NativeSocksRead;
use crate::socks_handshake::{SocksConnectHost, is_sing_uot_magic_host_bytes};

use super::session::{HttpBodyFraming, HttpTarget, ParsedProxyRequest, ParsedResponseHead};
use super::tls_accept::{
    HttpView, InboundClientIo, MAX_CHUNK_LINE_BYTES, MAX_HTTP_HEAD_BYTES, MAX_HTTP_HEADERS,
};

// The limit counts bytes before the first delimiter, not the delimiter
// itself or any body bytes read alongside it. Keep a possible partial
// delimiter when the limit falls inside a fragmented CRLF sequence.
struct Boundary {
    delimiter: &'static [u8],
    limit: usize,
    scan_from: usize,
}

impl Boundary {
    const HEAD: Self = Self {
        delimiter: b"\r\n\r\n",
        limit: MAX_HTTP_HEAD_BYTES,
        scan_from: 0,
    };
    const LINE: Self = Self {
        delimiter: b"\r\n",
        limit: MAX_CHUNK_LINE_BYTES,
        scan_from: 0,
    };

    fn locate(&mut self, input: &[u8]) -> Result<Option<usize>, ()> {
        let pending = input.get(self.scan_from..).ok_or(())?;
        if let Some(at) = pending
            .windows(self.delimiter.len())
            .position(|w| w == self.delimiter)
        {
            let end = self.scan_from + at;
            return if end <= self.limit {
                Ok(Some(end))
            } else {
                Err(())
            };
        }
        // With no complete match, only these last bytes can start the
        // delimiter. The next read need not scan the preceding data again.
        self.scan_from = input.len().saturating_sub(self.delimiter.len() - 1);
        if input.len() > self.limit
            && !(self.scan_from..=self.limit).any(|start| {
                input
                    .get(start..)
                    .is_some_and(|tail| self.delimiter.starts_with(tail))
            })
        {
            return Err(());
        }
        Ok(None)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Anti-smuggling HTTP/1.1 request head parser validates request line, headers, Host, Upgrade, framing, and keep-alive atomically"
)]
pub(super) async fn read_proxy_request(
    io: &mut InboundClientIo,
    prebuf: &mut Vec<u8>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<Option<ParsedProxyRequest>, StatusCode> {
    let deadline = Instant::now() + timeout;
    let mut chunk = vec![0u8; 4096];
    let mut boundary = Boundary::HEAD;
    let head_end = loop {
        if let Some(pos) = boundary
            .locate(prebuf)
            .map_err(|()| StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?
        {
            break pos;
        }
        let n = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(StatusCode::REQUEST_TIMEOUT),
            () = tokio::time::sleep_until(deadline.into()) => return Err(StatusCode::REQUEST_TIMEOUT),
            res = io.read(&mut chunk) => res.map_err(|_| StatusCode::BAD_REQUEST)?,
        };
        if n == 0 {
            if prebuf.is_empty() {
                return Ok(None);
            }
            return Err(StatusCode::BAD_REQUEST);
        }
        let Some(slice) = chunk.get(..n) else {
            return Err(StatusCode::BAD_REQUEST);
        };
        prebuf.extend_from_slice(slice);
    };

    let Some(head_bytes) = prebuf.get(..head_end) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(StatusCode::BAD_REQUEST)?;
    if req_line.contains(['\r', '\n']) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut parts = req_line.split(' ');
    let method_str = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let target = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    let version = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
    if parts.next().is_some()
        || !is_valid_tchar_token(method_str.as_bytes())
        || target.is_empty()
        || target.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let method = Method::from_bytes(method_str.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    };

    let mut header_map = HeaderMap::new();
    let mut headers_ordered = Vec::new();
    let mut count = 0usize;
    for line in lines {
        if line.contains(['\r', '\n']) || line.starts_with([' ', '\t']) {
            return Err(StatusCode::BAD_REQUEST);
        }
        count += 1;
        if count > MAX_HTTP_HEADERS {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        let (name_raw, value_raw) = line.split_once(':').ok_or(StatusCode::BAD_REQUEST)?;
        if !is_valid_tchar_token(name_raw.as_bytes()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let value_trimmed = value_raw.trim_matches([' ', '\t']);
        if value_trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(StatusCode::BAD_REQUEST);
        }
        let name = HeaderName::from_bytes(name_raw.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let value =
            HeaderValue::from_bytes(value_trimmed.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        header_map.append(name.clone(), value.clone());
        headers_ordered.push((name, value));
    }

    let target_owned = target.to_owned();
    prebuf.drain(..head_end + 4);

    let host_vals: Vec<_> = header_map.get_all(HOST).iter().collect();
    if host_vals.len() > 1 || (is_http11 && host_vals.is_empty()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host_header = match host_vals.first() {
        Some(val) => Some(val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?.to_owned()),
        None => None,
    };

    if header_map.contains_key(UPGRADE) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let framing = parse_anti_smuggling_framing(&header_map, is_http11, true)?;
    if method == Method::CONNECT && framing != HttpBodyFraming::None {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut connection_tokens = Vec::new();
    let mut has_conn_close = false;
    for val in header_map.get_all(CONNECTION) {
        let text = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        for tok in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let lower = tok.to_ascii_lowercase();
            if lower == "close" {
                has_conn_close = true;
            }
            connection_tokens.push(lower);
        }
    }

    let mut proxy_auth_headers = Vec::new();
    for val in header_map.get_all("proxy-authorization") {
        let s = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        proxy_auth_headers.push(s.to_owned());
    }

    // RFC 9112 section 9.3 forbids a persistent proxy connection with a 1.0 client.
    let keep_alive = is_http11 && !has_conn_close;

    Ok(Some(ParsedProxyRequest {
        method,
        target: target_owned,
        headers: headers_ordered,
        host_header,
        connection_tokens,
        proxy_auth_headers,
        framing,
        keep_alive,
        is_http11,
    }))
}

#[allow(
    clippy::too_many_lines,
    reason = "Upstream HTTP/1.1 response head parser keeps status validation, header bounds, framing, and keep-alive logic linear"
)]
pub(super) async fn read_upstream_response_head<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    is_head_req: bool,
    client_keep_alive: bool,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
) -> io::Result<ParsedResponseHead> {
    let mut chunk = vec![0u8; 4096];
    let mut boundary = Boundary::HEAD;
    let head_end = loop {
        if let Some(pos) = boundary.locate(prebuf).map_err(|()| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream HTTP response headers exceed 64 KiB",
            )
        })? {
            break pos;
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if let Some(p) = policy {
            p.record_activity();
        }
        let Some(slice) = chunk.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream read length",
            ));
        };
        prebuf.extend_from_slice(slice);
    };

    let Some(head_bytes) = prebuf.get(..head_end) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid upstream response head boundary",
        ));
    };
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 status head"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty response status"))?;
    if status_line.contains(['\r', '\n']) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid status line"));
    }
    let (ver, rest) = status_line
        .split_once(' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed status line"))?;
    let resp_is_11 = match ver {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad HTTP version")),
    };
    let (code_str, reason) = rest.split_once(' ').unwrap_or((rest, ""));
    let status = StatusCode::from_bytes(code_str.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid three-digit status"))?
        .as_u16();
    if !(100..=599).contains(&status) || reason.contains(['\r', '\n']) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid status code"));
    }
    if status == 101 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected protocol switch on ordinary HTTP proxy",
        ));
    }

    let mut header_map = HeaderMap::new();
    let mut headers_ordered = Vec::new();
    let mut count = 0usize;
    for line in lines {
        if line.contains(['\r', '\n']) || line.starts_with([' ', '\t']) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad upstream header"));
        }
        count += 1;
        if count > MAX_HTTP_HEADERS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many headers"));
        }
        let (name_raw, value_raw) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing header colon"))?;
        if !is_valid_tchar_token(name_raw.as_bytes()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid header token"));
        }
        let value_trimmed = value_raw.trim_matches([' ', '\t']);
        if value_trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "control byte in header"));
        }
        let name = HeaderName::from_bytes(name_raw.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid header name"))?;
        let value = HeaderValue::from_bytes(value_trimmed.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid header value"))?;
        header_map.append(name.clone(), value.clone());
        headers_ordered.push((name, value));
    }
    let reason_owned = reason.to_owned();
    prebuf.drain(..head_end + 4);

    let parsed_framing = parse_anti_smuggling_framing(&header_map, resp_is_11, false)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ambiguous response framing"))?;

    let mut connection_tokens = Vec::new();
    for val in header_map.get_all(CONNECTION) {
        if let Ok(text) = val.to_str() {
            for tok in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                connection_tokens.push(tok.to_ascii_lowercase());
            }
        }
    }

    let bodiless = is_bodiless_response(is_head_req, status);
    let content_length_raw = match parsed_framing {
        HttpBodyFraming::ContentLength(n) => Some(n),
        _ => None,
    };
    let (framing, client_close) = if bodiless {
        (HttpBodyFraming::None, !client_keep_alive)
    } else {
        match parsed_framing {
            HttpBodyFraming::ContentLength(n) => {
                (HttpBodyFraming::ContentLength(n), !client_keep_alive)
            }
            HttpBodyFraming::Chunked => (HttpBodyFraming::Chunked, !client_keep_alive),
            HttpBodyFraming::None => (HttpBodyFraming::None, true),
        }
    };

    Ok(ParsedResponseHead {
        status,
        reason: reason_owned,
        headers: headers_ordered,
        connection_tokens,
        framing,
        content_length_raw,
        client_close,
    })
}

pub(super) fn parse_anti_smuggling_framing(
    headers: &HeaderMap,
    is_http11: bool,
    is_request: bool,
) -> Result<HttpBodyFraming, StatusCode> {
    let te_vals: Vec<_> = headers.get_all(TRANSFER_ENCODING).iter().collect();
    let cl_vals: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if !te_vals.is_empty() && !cl_vals.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !te_vals.is_empty() {
        if !is_http11 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut codings = Vec::new();
        for val in te_vals {
            let text = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            for tok in text.split(',').map(str::trim) {
                if tok.is_empty() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                codings.push(tok.to_ascii_lowercase());
            }
        }
        if codings.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let chunked_count = codings.iter().filter(|c| c.as_str() == "chunked").count();
        if chunked_count != 1 || codings.last().map(String::as_str) != Some("chunked") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if codings.len() > 1 {
            return Err(if is_request {
                StatusCode::NOT_IMPLEMENTED
            } else {
                StatusCode::BAD_GATEWAY
            });
        }
        return Ok(HttpBodyFraming::Chunked);
    }
    if !cl_vals.is_empty() {
        // RFC 9112 section 6.3 item 5 + RFC 9110 section 5.6.1.2: comma-separated identical values,
        // OWS and ignored empty list elements are valid; any differing/invalid value is rejected.
        let mut value: Option<u64> = None;
        for val in cl_vals {
            let text = val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            for item in text.split(',').map(|part| part.trim_matches([' ', '\t'])) {
                if item.is_empty() {
                    continue;
                }
                if !item.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let n: u64 = item.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
                if value.is_some_and(|prev| prev != n) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                value = Some(n);
            }
        }
        return value
            .map(HttpBodyFraming::ContentLength)
            .ok_or(StatusCode::BAD_REQUEST);
    }
    Ok(HttpBodyFraming::None)
}

pub(super) fn verify_proxy_basic_auth(
    headers: &[String],
    plan: HttpView<'_>,
    now_unix_ms: i64,
) -> Option<String> {
    if headers.len() != 1 {
        return None;
    }
    let raw = headers.first()?.trim();
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        return None;
    }
    let decoded = Zeroizing::new(Base64::decode_vec(token).ok()?);
    let colon = decoded.iter().position(|&b| b == b':')?;
    let (user_bytes, rest) = decoded.split_at_checked(colon)?;
    let pass_bytes = rest.get(1..)?;
    if user_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
        || pass_bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let username = std::str::from_utf8(user_bytes).ok()?;
    let password = std::str::from_utf8(pass_bytes).ok()?;
    plan.authenticate_basic_at(username, password, now_unix_ms)
}

pub(super) fn resolve_proxy_target(req: &ParsedProxyRequest, allow_transparent: bool) -> HttpTarget {
    if req.method == Method::CONNECT {
        return parse_connect_target(&req.target, req.host_header.as_deref());
    }
    if req.target.contains('#') {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "fragment in request-target");
    }
    if req.target.starts_with('/') {
        if !allow_transparent {
            return HttpTarget::RejectStatus(
                StatusCode::BAD_REQUEST,
                "origin-form requires allowTransparent: true",
            );
        }
        let Some(host_hdr) = req.host_header.as_deref() else {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "missing Host header");
        };
        let Ok((host, port, canon_host)) = parse_authority(host_hdr, Some(80)) else {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid Host header");
        };
        return HttpTarget::Forward {
            host,
            port,
            canonical_host_hdr: canon_host,
            origin_target: req.target.clone(),
        };
    }
    if req.target == "*" {
        if req.method != Method::OPTIONS || !allow_transparent {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "asterisk-form not permitted");
        }
        let Some(host_hdr) = req.host_header.as_deref() else {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "missing Host header");
        };
        let Ok((host, port, canon_host)) = parse_authority(host_hdr, Some(80)) else {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid Host header");
        };
        return HttpTarget::Forward {
            host,
            port,
            canonical_host_hdr: canon_host,
            origin_target: "*".to_owned(),
        };
    }

    let Some((scheme, rest)) = req.target.split_once("://") else {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid proxy request-target");
    };
    if !scheme.eq_ignore_ascii_case("http") {
        // Ordinary proxy requests with non-http:// URIs return 501 Not Implemented.
        return HttpTarget::RejectStatus(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported proxy URI scheme",
        );
    }
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "userinfo in proxy URI forbidden");
    }
    let Ok((host, port, canon_host)) = parse_authority(authority, Some(80)) else {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid proxy URI authority");
    };
    let origin_target = if tail.is_empty() {
        if req.method == Method::OPTIONS {
            "*".to_owned()
        } else {
            "/".to_owned()
        }
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    HttpTarget::Forward {
        host,
        port,
        canonical_host_hdr: canon_host,
        origin_target,
    }
}

pub(super) fn parse_connect_target(authority: &str, host_header: Option<&str>) -> HttpTarget {
    if authority.contains('@') || authority.contains('/') || authority.contains('?') {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid CONNECT authority");
    }
    let Ok((raw_host, port, _)) = split_host_port(authority, None) else {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid CONNECT authority");
    };
    if is_sing_uot_magic_host_bytes(raw_host.as_bytes()) {
        return HttpTarget::Connect {
            host: SocksConnectHost::Domain(raw_host.as_bytes().into()),
            port,
            is_sing_uot: true,
        };
    }
    if port == 0 {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "zero CONNECT port");
    }
    let Ok(socks_host) = parse_socks_host(raw_host) else {
        return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid CONNECT host");
    };
    if let Some(hdr) = host_header
        && !hdr.is_empty()
    {
        let Ok((hdr_host, hdr_port, _)) = parse_authority(hdr, Some(port)) else {
            return HttpTarget::RejectStatus(StatusCode::BAD_REQUEST, "invalid Host on CONNECT");
        };
        if hdr_host != socks_host || hdr_port != port {
            return HttpTarget::RejectStatus(
                StatusCode::BAD_REQUEST,
                "CONNECT authority mismatches Host header",
            );
        }
    }
    HttpTarget::Connect {
        host: socks_host,
        port,
        is_sing_uot: false,
    }
}

pub(super) fn split_host_port(input: &str, default_port: Option<u16>) -> Result<(&str, u16, bool), ()> {
    if let Some(after_open) = input.strip_prefix('[') {
        let (addr, rest) = after_open.split_once(']').ok_or(())?;
        if rest.is_empty() {
            let p = default_port.ok_or(())?;
            return Ok((addr, p, false));
        }
        let port_str = rest.strip_prefix(':').ok_or(())?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let port: u16 = port_str.parse().map_err(|_| ())?;
        return Ok((addr, port, true));
    }
    if let Some((host, port_str)) = input.rsplit_once(':') {
        if host.contains(':') {
            return Err(());
        }
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let port: u16 = port_str.parse().map_err(|_| ())?;
        return Ok((host, port, true));
    }
    let p = default_port.ok_or(())?;
    Ok((input, p, false))
}

pub(super) fn parse_socks_host(raw_host: &str) -> Result<SocksConnectHost, ()> {
    if raw_host.is_empty() || raw_host.len() > 255 {
        return Err(());
    }
    if let Ok(ip) = raw_host.parse::<IpAddr>() {
        return Ok(SocksConnectHost::Ip(ip.to_canonical()));
    }
    let host_bytes = raw_host.as_bytes();
    if host_bytes.iter().any(|&b| b <= b' ' || b >= 0x7f || b == b'/') {
        return Err(());
    }
    Ok(SocksConnectHost::Domain(
        raw_host.to_ascii_lowercase().into_bytes().into_boxed_slice(),
    ))
}

pub(super) fn parse_authority(input: &str, default_port: Option<u16>) -> Result<(SocksConnectHost, u16, String), ()> {
    let (raw_host, port, _had_port) = split_host_port(input, default_port)?;
    if port == 0 {
        return Err(());
    }
    let host = parse_socks_host(raw_host)?;
    let canon_host = match &host {
        SocksConnectHost::Ip(IpAddr::V6(v6)) => {
            if port == 80 {
                format!("[{v6}]")
            } else {
                format!("[{v6}]:{port}")
            }
        }
        SocksConnectHost::Ip(IpAddr::V4(v4)) => {
            if port == 80 {
                v4.to_string()
            } else {
                format!("{v4}:{port}")
            }
        }
        SocksConnectHost::Domain(dom) => {
            let s = std::str::from_utf8(dom).map_err(|_| ())?;
            if port == 80 {
                s.to_owned()
            } else {
                format!("{s}:{port}")
            }
        }
    };
    Ok((host, port, canon_host))
}

pub(super) fn is_hop_by_hop_header(lower_name: &str, extra_tokens: &[String]) -> bool {
    matches!(
        lower_name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-authorization"
            | "proxy-authenticate"
    ) || extra_tokens.iter().any(|t| t == lower_name)
}

// Only a complete list member is an expectation. A quoted extension may
// contain commas, escaped quotes and the literal text "100-continue".
fn expectations(value: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    value
        .split(move |ch| {
            if escaped {
                escaped = false;
            } else if quoted && ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = !quoted;
            } else {
                return !quoted && ch == ',';
            }
            false
        })
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

fn append_field(out: &mut String, name: &str, value: &str) {
    out.push_str(name);
    out.push_str(": ");
    out.push_str(value);
    out.push_str("\r\n");
}

pub(super) fn serialize_upstream_request_head(
    req: &ParsedProxyRequest,
    canonical_host_hdr: &str,
    origin_target: &str,
) -> (String, bool) {
    let mut expect_continue = false;
    let mut out = String::with_capacity(512);
    let _ = write!(out, "{} {} HTTP/1.1\r\n", req.method.as_str(), origin_target);
    let _ = write!(out, "Host: {canonical_host_hdr}\r\n");
    out.push_str("Connection: close\r\n");
    for (name, val) in &req.headers {
        let lower = name.as_str();
        if lower == "host" || is_hop_by_hop_header(lower, &req.connection_tokens) {
            continue;
        }
        if lower == "content-length" {
            continue;
        }
        let Ok(value) = val.to_str() else { continue };
        if lower == "expect" {
            // Forwarding to HTTP/1.1 must not create a new handshake for
            // a 1.0 client (RFC 9110 section 10.1.1).
            let is_continue = |item: &str| item.eq_ignore_ascii_case("100-continue");
            if !req.is_http11 {
                for item in expectations(value).filter(|item| !is_continue(item)) {
                    append_field(&mut out, lower, item);
                }
                continue;
            }
            expect_continue |= expectations(value).any(is_continue);
        }
        append_field(&mut out, lower, value);
    }
    match req.framing {
        HttpBodyFraming::None => {}
        HttpBodyFraming::ContentLength(n) => {
            let _ = write!(out, "Content-Length: {n}\r\n");
        }
        HttpBodyFraming::Chunked => {
            out.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    out.push_str("\r\n");
    (out, expect_continue)
}

pub(super) fn serialize_client_response_head(resp: &ParsedResponseHead) -> String {
    // The space after the status code is required even for an empty reason.
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    out.reserve(512);
    match (resp.status, resp.client_close) {
        (100..=199, _) => {}
        (_, true) => out.push_str("Connection: close\r\n"),
        _ => out.push_str("Connection: keep-alive\r\n"),
    }
    for (name, val) in &resp.headers {
        let lower = name.as_str();
        if lower == "content-length" || is_hop_by_hop_header(lower, &resp.connection_tokens) {
            continue;
        }
        if let Ok(value) = val.to_str() {
            append_field(&mut out, lower, value);
        }
    }
    match resp.framing {
        HttpBodyFraming::None => {
            // HEAD and 304 can describe a selected representation. The status
            // prohibition for 1xx and 204 takes precedence even on HEAD.
            if !matches!(resp.status, 100..=199 | 204)
                && let Some(len) = resp.content_length_raw
            {
                let _ = write!(out, "Content-Length: {len}\r\n");
            }
        }
        HttpBodyFraming::ContentLength(n) => {
            let _ = write!(out, "Content-Length: {n}\r\n");
        }
        HttpBodyFraming::Chunked => {
            out.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    out.push_str("\r\n");
    out
}

pub(super) const fn is_bodiless_response(is_head_req: bool, status: u16) -> bool {
    is_head_req || matches!(status, 100..=199 | 204 | 304)
}

// RFC 9110 section 15.3.6 prohibits content in a 205. Unlike a 204, the
// response still has ordinary HTTP/1.1 framing (RFC 9112 section 6.3).
// Consume the empty message before publishing a successful response.
pub(super) async fn read_empty_reset_content<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    framing: HttpBodyFraming,
) -> io::Result<()> {
    let nonempty = || io::Error::new(io::ErrorKind::InvalidData, "nonempty HTTP 205 response");
    match framing {
        HttpBodyFraming::ContentLength(0) => Ok(()),
        HttpBodyFraming::ContentLength(_) => Err(nonempty()),
        HttpBodyFraming::Chunked => {
            if read_chunk_size_line_from_socks(reader, prebuf).await? != 0 {
                return Err(nonempty());
            }
            consume_chunk_trailers_from_socks(reader, prebuf).await
        }
        HttpBodyFraming::None => {
            if !prebuf.is_empty() || reader.read(&mut [0_u8; 1]).await? != 0 {
                return Err(nonempty());
            }
            Ok(())
        }
    }
}

pub(super) async fn write_connect_200(
    client: &mut InboundClientIo,
    cancellation: &CancellationToken,
    deadline: Instant,
) -> io::Result<()> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = tokio::time::sleep_until(deadline.into()) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        res = async {
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            client.flush().await
        } => res,
    }
}

pub(super) async fn write_http_error_response(
    client: &mut (impl AsyncWrite + Unpin + Send),
    status: StatusCode,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("Error");
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Length: 0\r\n",
        status.as_u16(),
        reason
    );
    for (k, v) in extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    tokio::time::timeout(super::HTTP_CLOSE_GRACE, async {
        client.write_all(head.as_bytes()).await?;
        client.flush().await?;
        client.shutdown().await
    })
    .await?
}

pub(super) async fn read_crlf_line_from_socks<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut boundary = Boundary::LINE;
    loop {
        if let Some(pos) = boundary
            .locate(prebuf)
            .map_err(|()| io::Error::new(io::ErrorKind::InvalidData, "chunk line too long"))?
        {
            let line = prebuf
                .get(..pos)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
                .to_vec();
            prebuf.drain(..pos + 2);
            return Ok(line);
        }
        let mut buf = [0u8; 1024];
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let Some(slice) = buf.get(..n) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk read length"));
        };
        prebuf.extend_from_slice(slice);
    }
}

pub(super) fn parse_chunk_size_bytes(line: &[u8]) -> io::Result<u64> {
    let s = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 chunk size"))?;
    // RFC 9112 section 7.1.1: chunk-ext allows BWS before ';' (Appendix B). Trim only that BWS.
    let hex = match s.split_once(';') {
        Some((before_ext, _)) => before_ext.trim_end_matches([' ', '\t']),
        None => s,
    };
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk hex size"));
    }
    u64::from_str_radix(hex, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))
}

pub(super) async fn read_chunk_size_line_from_socks<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
) -> io::Result<u64> {
    let line = read_crlf_line_from_socks(reader, prebuf).await?;
    parse_chunk_size_bytes(&line)
}

pub(super) async fn expect_crlf_from_socks<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
) -> io::Result<()> {
    while prebuf.len() < 2 {
        let mut b = [0u8; 64];
        let n = reader.read(&mut b).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let Some(slice) = b.get(..n) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid CRLF read length"));
        };
        prebuf.extend_from_slice(slice);
    }
    if prebuf.get(..2) != Some(b"\r\n".as_slice()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing chunk CRLF"));
    }
    prebuf.drain(..2);
    Ok(())
}

pub(super) async fn consume_chunk_trailers_from_socks<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
) -> io::Result<()> {
    let mut lines = 0usize;
    loop {
        let line = read_crlf_line_from_socks(reader, prebuf).await?;
        if line.is_empty() {
            return Ok(());
        }
        lines += 1;
        if lines > MAX_HTTP_HEADERS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many chunk trailers"));
        }
    }
}

pub(super) fn is_valid_tchar_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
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

#[cfg(test)]
#[path = "../unit_tests/chunk_ext_bws_tests.rs"]
mod chunk_ext_bws_tests;

#[cfg(test)]
#[path = "../unit_tests/content_length_list_tests.rs"]
mod content_length_list_tests;

#[cfg(test)]
#[path = "../unit_tests/http_response_lengths.rs"]
mod response_lengths;

#[cfg(test)]
#[path = "../unit_tests/http_field_limits.rs"]
mod field_limits;
