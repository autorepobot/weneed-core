// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Traditional HTTP carriers for the native VLESS request and relay path.
//! H1 retires the HTTP parser after one exchange; H2 retains the stream framing.

use std::{
    io,
    time::{Duration, Instant},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::{
    Method, Response, StatusCode,
    header::{HeaderName, HeaderValue},
    uri::{Authority, PathAndQuery},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use weneed_config_adapter::{LegacyHttpPlan, LegacyHttpVersions};
use weneed_reality_server_flight::CancellationToken;
use weneed_xhttp::http_authority::host_matches_authority;

use crate::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::vless_raw_io::RawIo;

pub mod h2_stream;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const NATIVE_MAX_HEAD_BYTES: usize = 32 * 1024;
const NATIVE_MAX_LINE_BYTES: usize = 8192;
const NATIVE_MAX_HEADER_COUNT: usize = 64;
const MAX_FIRST_BODY_BYTES: u64 = 64 * 1024;

pub fn pick_outbound_authority(plan: &LegacyHttpPlan) -> &Authority {
    let list = plan.outbound_authorities();
    let Some((first, rest)) = list.split_first() else {
        return plan.authority();
    };
    if rest.is_empty() {
        return first;
    }
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return first;
    }
    let len = u64::try_from(list.len()).unwrap_or(u64::MAX);
    let idx = usize::try_from(u64::from_le_bytes(bytes) % len).unwrap_or(0);
    list.get(idx).unwrap_or(first)
}

/// Establishes a legacy HTTP/1.1 or HTTP/2 outbound carrier stream according to `plan`.
///
/// # Errors
/// Returns an error if ALPN negotiation is incompatible, the establishment deadline expires,
/// the cancellation token triggers, or the underlying HTTP/1.1 or HTTP/2 handshake fails.
pub async fn connect(
    io: RawIo,
    is_ordinary_tls: bool,
    is_secure: bool,
    plan: &LegacyHttpPlan,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<RawIo> {
    select_establishment(
        async {
            match plan.versions() {
                LegacyHttpVersions::H1Only => {
                    if is_ordinary_tls
                        && io
                            .negotiated_alpn()
                            .is_some_and(|alpn| !alpn.is_empty() && alpn != b"http/1.1")
                    {
                        return Err(invalid("legacy HTTP/1.1 TLS negotiated unsupported ALPN"));
                    }
                    client_h1(io, plan)
                        .await
                        .map(|io| RawIo::Http1(Box::new(io)))
                }
                LegacyHttpVersions::H2Only => {
                    if is_ordinary_tls && io.negotiated_alpn() != Some(b"h2") {
                        return Err(invalid("legacy HTTP/2 TLS did not negotiate h2"));
                    }
                    h2_stream::ClientIo::open(io, is_secure, plan)
                        .await
                        .map(|io| RawIo::LegacyH2(Box::new(io)))
                }
                LegacyHttpVersions::H1AndH2 => {
                    if is_ordinary_tls {
                        match io.negotiated_alpn() {
                            Some(b"h2") => h2_stream::ClientIo::open(io, is_secure, plan)
                                .await
                                .map(|io| RawIo::LegacyH2(Box::new(io))),
                            None | Some(b"" | b"http/1.1") => client_h1(io, plan)
                                .await
                                .map(|io| RawIo::Http1(Box::new(io))),
                            Some(_) => {
                                Err(invalid("legacy HTTP auto TLS negotiated unsupported ALPN"))
                            }
                        }
                    } else {
                        h2_stream::ClientIo::open(io, is_secure, plan)
                            .await
                            .map(|io| RawIo::LegacyH2(Box::new(io)))
                    }
                }
            }
        },
        Some(deadline),
        cancel,
    )
    .await
}

/// Peeks the leading bytes of `io` to detect an HTTP/2 cleartext preface while preserving them.
///
/// # Errors
/// Returns an error if reading from `io` fails.
pub async fn peek_is_h2c_preface<IO: AsyncRead + Unpin>(
    mut io: IO,
) -> io::Result<(bool, PrefixedIo<IO>)> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut buf = Vec::with_capacity(H2_PREFACE.len());
    let mut byte = [0_u8; 1];
    while buf.len() < H2_PREFACE.len() {
        let n = io.read(&mut byte).await?;
        if n == 0 {
            return Ok((
                false,
                PrefixedIo {
                    io,
                    prefix: bytes::Bytes::from(buf),
                },
            ));
        }
        buf.push(byte[0]);
        if !H2_PREFACE.starts_with(&buf) {
            return Ok((
                false,
                PrefixedIo {
                    io,
                    prefix: bytes::Bytes::from(buf),
                },
            ));
        }
    }
    Ok((
        true,
        PrefixedIo {
            io,
            prefix: bytes::Bytes::from(buf),
        },
    ))
}

async fn client_h1(io: RawIo, plan: &LegacyHttpPlan) -> io::Result<BufReader<RawIo>> {
    use std::fmt::Write as _;

    let mut io = BufReader::new(io);
    let authority = pick_outbound_authority(plan);
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        plan.method(),
        plan.path(),
        authority,
    );
    if plan.is_native() {
        for (name, val) in plan.ordered_headers() {
            let _ = write!(request, "{name}: {val}\r\n");
        }
    }
    request.push_str("\r\n");
    if plan.is_native() {
        check_native_h1_wire_budget(&request)?;
    }
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    let head = read_h1_head(&mut io, plan.is_native()).await?;
    let mut lines = head.split("\r\n");
    let Some(line) = lines.next() else {
        return Err(invalid("empty legacy HTTP/1.1 response head"));
    };
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default().parse::<StatusCode>();
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(invalid("invalid legacy HTTP/1.1 response line"));
    }
    if plan.is_native() && lines.filter(|l| !l.is_empty()).count() > NATIVE_MAX_HEADER_COUNT {
        return Err(invalid("legacy HTTP/1.1 response exceeds 64 headers"));
    }
    if status.ok() != Some(StatusCode::OK) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("legacy HTTP/1.1 response status: {}", line.escape_debug()),
        ));
    }
    // The peer may advertise chunked encoding before hijacking the socket.
    // The head is the entire HTTP exchange, and buffered VLESS bytes stay in io.
    Ok(io)
}

fn check_native_h1_wire_budget(wire: &str) -> io::Result<()> {
    if wire.len() > NATIVE_MAX_HEAD_BYTES {
        return Err(invalid("legacy HTTP/1.1 head exceeds 32768 bytes"));
    }
    let body = wire.strip_suffix("\r\n\r\n").unwrap_or(wire);
    let mut lines = body.split("\r\n");
    let Some(start) = lines.next() else {
        return Err(invalid("empty legacy HTTP/1.1 head"));
    };
    if start.len() + 2 > NATIVE_MAX_LINE_BYTES {
        return Err(invalid("legacy HTTP/1.1 start line exceeds 8192 bytes"));
    }
    let mut count = 0_usize;
    for line in lines {
        count += 1;
        if count > NATIVE_MAX_HEADER_COUNT {
            return Err(invalid("legacy HTTP/1.1 head exceeds 64 header lines"));
        }
        if line.len() + 2 > NATIVE_MAX_LINE_BYTES {
            return Err(invalid("legacy HTTP/1.1 header line exceeds 8192 bytes"));
        }
    }
    Ok(())
}

pub fn request_status(
    plan: &LegacyHttpPlan,
    method: &Method,
    authority: Option<&str>,
    path: Option<&PathAndQuery>,
) -> StatusCode {
    if plan.check_authority()
        && !authority.is_some_and(|host| host.eq_ignore_ascii_case(plan.authority().as_str()))
    {
        StatusCode::BAD_REQUEST
    } else if path != Some(plan.path()) {
        StatusCode::NOT_FOUND
    } else if method != plan.method() {
        StatusCode::METHOD_NOT_ALLOWED
    } else {
        StatusCode::OK
    }
}

pub fn validate_h2_request(
    plan: &LegacyHttpPlan,
    request: &http::Request<h2::RecvStream>,
    is_plain_security: bool,
) -> StatusCode {
    let uri = request.uri();
    let authority = uri.authority().map(http::uri::Authority::as_str);
    let scheme_ok = if is_plain_security {
        matches!(uri.scheme_str(), Some("http" | "https"))
    } else {
        uri.scheme_str() == Some("https")
    };
    let mut hosts = request.headers().get_all(http::header::HOST).iter();
    if !scheme_ok
        || hosts.next().is_some_and(|h| match (h.to_str(), authority) {
            (Ok(host), Some(auth)) => !host.eq_ignore_ascii_case(auth),
            _ => true,
        })
        || hosts.next().is_some()
    {
        return StatusCode::BAD_REQUEST;
    }
    if !plan.is_native() {
        return request_status(plan, request.method(), authority, uri.path_and_query());
    }
    if plan.check_authority() {
        let Some(actual) = authority else {
            return StatusCode::BAD_REQUEST;
        };
        if !plan
            .inbound_hosts()
            .iter()
            .any(|expected| host_matches_authority(expected, actual))
        {
            return StatusCode::NOT_FOUND;
        }
    }
    let Some(pq) = uri.path_and_query() else {
        return StatusCode::BAD_REQUEST;
    };
    let path_ok = if plan.path().query().is_some() {
        pq.as_str().starts_with(plan.path().as_str())
    } else {
        pq.path().starts_with(plan.path().path())
    };
    if !path_ok {
        return StatusCode::NOT_FOUND;
    }
    let method = request.method();
    if matches!(*method, Method::HEAD | Method::CONNECT | Method::TRACE)
        || (!plan.inbound_method_any() && method != plan.method())
    {
        return StatusCode::METHOD_NOT_ALLOWED;
    }
    for (expected_name, allowed_vals) in plan.request_headers() {
        let matched = request.headers().iter().any(|(name, val)| {
            name.as_str().eq_ignore_ascii_case(expected_name)
                && val.to_str().is_ok_and(|s| {
                    let trimmed = s.trim_matches([' ', '\t']);
                    allowed_vals.iter().any(|candidate| candidate == trimmed)
                })
        });
        if !matched {
            return StatusCode::NOT_FOUND;
        }
    }
    StatusCode::OK
}

pub fn build_h2_ok_response(plan: &LegacyHttpPlan) -> Response<()> {
    let mut headers = Response::new(());
    if !plan.is_native()
        || !plan
            .response_headers()
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
    {
        headers.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    if plan.is_native() {
        for (name, value) in plan.response_headers() {
            if let (Ok(hdr_name), Ok(hdr_val)) = (
                HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.headers_mut().append(hdr_name, hdr_val);
            }
        }
    }
    headers
}

pub fn h2_idle_timeout(plan: &LegacyHttpPlan) -> Option<Duration> {
    if plan.is_native() {
        (plan.idle_timeout_secs() > 0)
            .then(|| Duration::from_secs(u64::from(plan.idle_timeout_secs())))
    } else {
        Some(Duration::from_secs(60))
    }
}

pub async fn wait_h2_idle(timeout: Option<Duration>) {
    match timeout {
        Some(dur) => tokio::time::sleep(dur).await,
        None => std::future::pending().await,
    }
}

/// Accepts a legacy HTTP/1.1 inbound request and returns the hijacked buffered stream.
///
/// # Errors
/// Returns an error if reading the request head, validating it, or writing the response fails.
pub async fn accept_h1<T>(io: T, plan: &LegacyHttpPlan) -> io::Result<BufReader<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    accept_h1_with_xff(io, plan).await.map(|(io, _)| io)
}

/// Accepts a legacy HTTP/1.1 inbound request and returns both the hijacked stream and any
/// `X-Forwarded-For` header values.
///
/// # Errors
/// Returns an error if reading the request head, validating it, or writing the response fails.
pub async fn accept_h1_with_xff<T>(
    io: T,
    plan: &LegacyHttpPlan,
) -> io::Result<(BufReader<T>, Vec<String>)>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    use std::fmt::Write as _;

    let mut io = BufReader::new(io);
    let head = read_h1_head(&mut io, plan.is_native()).await?;
    let status = h1_request_status(&head, plan);
    let xff_headers = extract_h1_xff_headers(&head);
    let phrase = status.canonical_reason().unwrap_or_default();
    // Both HTTP/1.1 variants use raw bytes after the response head. In the
    // mihomo variant Content-Length marks the initial prefix within that stream.
    let mut response = format!("HTTP/1.1 {} {phrase}\r\n", status.as_u16());
    if status == StatusCode::OK && plan.is_native() {
        if !plan
            .response_headers()
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
        {
            response.push_str("Cache-Control: no-store\r\n");
        }
        for (name, value) in plan.response_headers() {
            let _ = write!(response, "{name}: {value}\r\n");
        }
        response.push_str("Connection: close\r\n\r\n");
    } else {
        response.push_str("Cache-Control: no-store\r\nConnection: close\r\n\r\n");
    }
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    if status != StatusCode::OK {
        return Err(invalid(format!(
            "legacy HTTP/1.1 rejected request: {status}"
        )));
    }
    Ok((io, xff_headers))
}

fn extract_h1_xff_headers(head: &str) -> Vec<String> {
    let mut lines = head.split("\r\n");
    let _ = lines.next();
    let mut xff = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("x-forwarded-for")
        {
            xff.push(value.trim_matches([' ', '\t']).to_owned());
        }
    }
    xff
}

fn h1_request_status(head: &str, plan: &LegacyHttpPlan) -> StatusCode {
    let mut lines = head.split("\r\n");
    let start_line = lines.next().unwrap_or_default();
    if plan.is_native() && start_line.len() + 2 > NATIVE_MAX_LINE_BYTES {
        return StatusCode::BAD_REQUEST;
    }
    let mut parts = start_line.split(' ');
    let (Some(method), Some(path), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return StatusCode::BAD_REQUEST;
    };
    let (Ok(method), Ok(path)) = (method.parse::<Method>(), path.parse::<PathAndQuery>()) else {
        return StatusCode::BAD_REQUEST;
    };
    let mut host = None;
    let mut length = None;
    let mut collected_headers: Vec<(&str, &str)> = Vec::new();
    for line in lines {
        if plan.is_native() {
            if line.len() + 2 > NATIVE_MAX_LINE_BYTES {
                return StatusCode::BAD_REQUEST;
            }
            if collected_headers.len() >= NATIVE_MAX_HEADER_COUNT {
                return StatusCode::BAD_REQUEST;
            }
        }
        let Some((name, value)) = line.split_once(':') else {
            return StatusCode::BAD_REQUEST;
        };
        let value = value.trim_matches([' ', '\t']);
        let Ok(header_name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            return StatusCode::BAD_REQUEST;
        };
        if http::HeaderValue::from_str(value).is_err() {
            return StatusCode::BAD_REQUEST;
        }
        match header_name {
            http::header::HOST => {
                if host.replace(value).is_some() {
                    return StatusCode::BAD_REQUEST;
                }
            }
            http::header::CONTENT_LENGTH => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return StatusCode::BAD_REQUEST;
                }
                length = value.parse::<u64>().ok();
                if length.is_none_or(|n| n > MAX_FIRST_BODY_BYTES) {
                    return StatusCode::PAYLOAD_TOO_LARGE;
                }
            }
            http::header::TRANSFER_ENCODING | http::header::UPGRADE => {
                return StatusCode::BAD_REQUEST;
            }
            _ => {}
        }
        collected_headers.push((name, value));
    }
    if !plan.is_native() {
        return request_status(plan, &method, host, Some(&path));
    }
    if plan.check_authority() {
        let Some(actual) = host else {
            return StatusCode::BAD_REQUEST;
        };
        if !plan
            .inbound_hosts()
            .iter()
            .any(|expected| host_matches_authority(expected, actual))
        {
            return StatusCode::NOT_FOUND;
        }
    }
    let path_ok = if plan.path().query().is_some() {
        path.as_str().starts_with(plan.path().as_str())
    } else {
        path.path().starts_with(plan.path().path())
    };
    if !path_ok {
        return StatusCode::NOT_FOUND;
    }
    if matches!(method, Method::HEAD | Method::CONNECT | Method::TRACE)
        || (!plan.inbound_method_any() && method != *plan.method())
    {
        return StatusCode::METHOD_NOT_ALLOWED;
    }
    for (expected_name, allowed_vals) in plan.request_headers() {
        let matched = collected_headers.iter().any(|(name, val)| {
            name.eq_ignore_ascii_case(expected_name)
                && allowed_vals.iter().any(|candidate| candidate == *val)
        });
        if !matched {
            return StatusCode::NOT_FOUND;
        }
    }
    StatusCode::OK
}

async fn read_h1_head<T: AsyncRead + Unpin>(
    io: &mut BufReader<T>,
    is_native: bool,
) -> io::Result<String> {
    let limit = if is_native {
        NATIVE_MAX_HEAD_BYTES
    } else {
        MAX_HEAD_BYTES
    };
    let mut head = Vec::new();
    loop {
        let part = io.fill_buf().await?;
        if part.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated legacy HTTP head",
            ));
        }
        let mut consumed = 0;
        for &byte in part {
            if head.len() >= limit {
                return Err(invalid("legacy HTTP head exceeds size limit"));
            }
            head.push(byte);
            consumed += 1;
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        io.consume(consumed);
        if head.ends_with(b"\r\n\r\n") {
            head.truncate(head.len().saturating_sub(4));
            return String::from_utf8(head)
                .map_err(|_| invalid("invalid legacy HTTP head encoding"));
        }
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn plans() -> (LegacyHttpPlan, LegacyHttpPlan) {
        let config = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"http-in",
                    "protocol":"vless",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"users":[{"uuid":"00000000-0000-0000-0000-000000000001"}]},
                    "transport":{
                        "type":"http",
                        "settings":{"httpVersions":["h1"],"host":"stream.test","path":"/path?x=1","method":"PUT"}
                    }
                }],
                "outbound":[{
                    "tag":"http-out",
                    "protocol":"vless",
                    "server":{"address":"127.0.0.1","port":1080},
                    "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                    "transport":{
                        "type":"http",
                        "settings":{"httpVersion":"h1","host":"stream.test","path":"/path?x=1","method":"PUT"}
                    }
                }],
                "route":{"final":"http-out"}
            }"#,
        )
        .unwrap();
        let inbound = config.inbounds()[0]
            .stream()
            .unwrap()
            .legacy_http()
            .unwrap()
            .clone();
        let outbound = config.outbounds()[0]
            .stream()
            .unwrap()
            .legacy_http()
            .unwrap()
            .clone();
        (inbound, outbound)
    }

    #[test]
    fn native_http_validates_host_independently_of_upgrade() {
        let (plan, _) = plans();
        for (host, status) in [
            ("STREAM.TEST:8443", StatusCode::OK),
            ("different.test", StatusCode::NOT_FOUND),
            ("stream.test:invalid", StatusCode::NOT_FOUND),
        ] {
            let head = format!("PUT /path?x=1 HTTP/1.1\r\nHost: {host}");
            assert_eq!(h1_request_status(&head, &plan), status, "{host}");
        }
    }

    #[tokio::test]
    async fn first_bytes_survive_split_head_and_both_request_line_formats() {
        for length_header in ["", "Content-Length: 3\r\n"] {
            let (mut peer, io) = tokio::io::duplex(256);
            let request = format!("PUT /path?x=1 HTTP/1.1\r\nHost: stream.test\r\n{length_header}");
            peer.write_all(request.as_bytes()).await.unwrap();
            let (plan, _) = plans();
            let accept = async {
                let mut stream = accept_h1(io, &plan).await.unwrap();
                let mut payload = [0; 8];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"vless-up");
                stream.write_all(b"vless-down").await.unwrap();
            };
            let send = async {
                tokio::task::yield_now().await;
                peer.write_all(b"\r\nvless-up").await.unwrap();
                let mut response = Vec::new();
                peer.read_to_end(&mut response).await.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert!(response.ends_with(b"\r\n\r\nvless-down"));
            };
            tokio::join!(accept, send);
        }
    }

    #[tokio::test]
    async fn client_validates_status_and_preserves_hijacked_response_bytes() {
        let (_, plan) = plans();
        for status in [b"200 OK".as_slice(), b"403 Forbidden".as_slice()] {
            let (mut peer, io) = tokio::io::duplex(256);
            let exchange = async {
                const EXPECTED: &[u8] = b"PUT /path?x=1 HTTP/1.1\r\nHost: stream.test\r\n\r\n";
                let mut request = [0; EXPECTED.len()];
                peer.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, EXPECTED);
                let response = [
                    b"HTTP/1.1 ".as_slice(),
                    status,
                    b"\r\nTransfer-Encoding: chunked\r\n\r\nraw-body".as_slice(),
                ]
                .concat();
                peer.write_all(&response).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(client_h1(RawIo::TestStream(io), &plan), exchange);
            if status.starts_with(b"200") {
                let mut body = Vec::new();
                result.unwrap().read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"raw-body");
            } else {
                assert!(
                    matches!(result, Err(error) if error.kind() == io::ErrorKind::ConnectionRefused)
                );
            }
        }
    }
}
