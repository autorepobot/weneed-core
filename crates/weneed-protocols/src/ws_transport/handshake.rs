// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::time::Instant;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::deadline::{HandshakeIo, WsDeadlineHandle};
use super::{StoredError, WsOptions, WsRole, WsStream};

const MAX_HEADERS: usize = 128;
pub(super) const MAX_HEADER_BYTES: usize = 64 * 1024;
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Perform one HTTP/1.1 client Upgrade within an absolute connection budget.
///
/// # Errors
/// Returns malformed/unsupported response, I/O, cancellation, or deadline errors.
pub async fn client_upgrade<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    options: WsOptions,
    absolute_deadline: Instant,
    cancellation: CancellationToken,
) -> io::Result<WsStream<IO>> {
    upgrade_with_handle(
        io,
        options,
        absolute_deadline,
        cancellation,
        WsDeadlineHandle::default(),
        WsRole::Client,
    )
    .await
}

/// Validate a bounded HTTP/1.1 server Upgrade and retain all pre-read bytes.
///
/// # Errors
/// Returns malformed/unsupported request, I/O, cancellation, or deadline errors.
pub async fn server_upgrade<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    options: WsOptions,
    absolute_deadline: Instant,
    cancellation: CancellationToken,
) -> io::Result<WsStream<IO>> {
    upgrade_with_handle(
        io,
        options,
        absolute_deadline,
        cancellation,
        WsDeadlineHandle::default(),
        WsRole::Server,
    )
    .await
}

pub(super) async fn upgrade_with_handle<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    options: WsOptions,
    absolute_deadline: Instant,
    cancellation: CancellationToken,
    deadlines: WsDeadlineHandle,
    role: WsRole,
) -> io::Result<WsStream<IO>> {
    options.validate(role)?;
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    if absolute_deadline <= Instant::now() {
        return Err(timed_out());
    }
    let mut io = HandshakeIo::new(io, deadlines.clone());
    let result = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(cancelled()),
        () = tokio::time::sleep_until(absolute_deadline.into()) => Err(timed_out()),
        result = handshake(&mut io, &options, role) => result,
    };
    let (pre_read, early_data, terminal, xff_headers) = result?;
    let mut stream = WsStream::with_deadlines(
        io.io,
        role,
        options,
        pre_read,
        early_data,
        cancellation,
        deadlines,
    );
    stream.xff_headers = xff_headers;
    if let Some(terminal) = &terminal {
        let original = terminal
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = original.as_ref() {
            stream.observe_failure(super::WsFailureOperation::Read, error);
        }
    }
    stream.read_io_terminal = terminal;
    Ok(stream)
}

async fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    options: &WsOptions,
    role: WsRole,
) -> io::Result<(Vec<u8>, Vec<u8>, Option<StoredError>, Vec<String>)> {
    let header_limit = if options.strict_native_wire_budget {
        32 * 1024
    } else {
        MAX_HEADER_BYTES
    };
    let max_field_count = if options.strict_native_wire_budget {
        64
    } else {
        MAX_HEADERS
    };
    match role {
        WsRole::Client => client_handshake(io, options, header_limit, max_field_count).await,
        WsRole::Server => server_handshake(io, options, header_limit, max_field_count).await,
    }
}

async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    options: &WsOptions,
    header_limit: usize,
    max_field_count: usize,
) -> io::Result<(Vec<u8>, Vec<u8>, Option<StoredError>, Vec<String>)> {
    let mut nonce = [0_u8; 16];
    random(&mut nonce)?;
    let key = base64_encode(&nonce, false, true);
    let early = (!options.early_data.is_empty())
        .then(|| base64_encode(&options.early_data, true, false));
    let target = match (&early, &options.early_data_header) {
        (Some(encoded), None) => format!("{}{encoded}", options.path),
        _ => options.path.clone(),
    };
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {}\r\n",
        target, options.host, key
    );
    append_headers(&mut request, &options.headers);
    if let (Some(encoded), Some(hdr_name)) = (&early, &options.early_data_header) {
        append_header_line(&mut request, hdr_name, encoded);
    }
    request.push_str("\r\n");
    check_wire_budget(
        request.as_bytes(),
        options.strict_native_wire_budget,
        header_limit,
        max_field_count,
    )?;
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    let (response, pre_read, terminal) = read_header(io, header_limit).await?;
    let header = Header::parse(&response, max_field_count, options.strict_native_wire_budget)?;
    let mut status = header.first.split_whitespace();
    if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
        return Err(invalid("WS Upgrade response must be HTTP/1.1 status 101"));
    }
    validate_upgrade(&header)?;
    if header.one("sec-websocket-accept")? != Some(accept(&key).as_str()) {
        return Err(invalid("WS Upgrade Sec-WebSocket-Accept mismatch"));
    }
    if header.one("sec-websocket-extensions")?.is_some() {
        return Err(invalid("WS extensions are unsupported"));
    }
    if let Some(protocol) = header.one("sec-websocket-protocol")? {
        let early_proto = if options
            .early_data_header
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case("sec-websocket-protocol"))
        {
            early.as_deref()
        } else {
            None
        };
        let literal_match = options
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-protocol"))
            .flat_map(|(_, v)| v.split(','))
            .map(|t| t.trim_matches([' ', '\t']))
            .any(|tok| !tok.is_empty() && tok == protocol);
        if early_proto != Some(protocol) && !literal_match {
            return Err(invalid("unexpected WS subprotocol response"));
        }
    }
    Ok((pre_read, Vec::new(), terminal, Vec::new()))
}

async fn server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    options: &WsOptions,
    header_limit: usize,
    max_field_count: usize,
) -> io::Result<(Vec<u8>, Vec<u8>, Option<StoredError>, Vec<String>)> {
    let (request, pre_read, terminal) = read_header(io, header_limit).await?;
    let header = Header::parse(&request, max_field_count, options.strict_native_wire_budget)?;
    let mut parts = header.first.split_whitespace();
    let (Some("GET"), Some(target), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("WS Upgrade requires GET with HTTP/1.1"));
    };
    validate_upgrade(&header)?;
    let host = header
        .one("host")?
        .ok_or_else(|| invalid("WS Upgrade Host is missing"))?;
    let host_ok = if options.hosts.is_empty() {
        host_matches(&options.host, host)
    } else {
        options.hosts.iter().any(|allowed| host_matches(allowed, host))
    };
    if !host_ok {
        return Err(invalid("WS Upgrade Host mismatch"));
    }
    if !options.request_headers.is_empty()
        && !options.request_headers.iter().all(|(req_name, allowed)| {
            header
                .fields
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(req_name))
                .any(|(_, val)| allowed.iter().any(|candidate| candidate == val))
        })
    {
        return Err(invalid("WS Upgrade requestHeaders mismatch"));
    }
    if header.one("sec-websocket-version")? != Some("13") {
        return Err(invalid("WS Upgrade version must be 13"));
    }
    let key = header
        .one("sec-websocket-key")?
        .ok_or_else(|| invalid("WS Upgrade key is missing"))?;
    if base64_decode(key, false)?.len() != 16 {
        return Err(invalid("WS Upgrade key must decode to 16 bytes"));
    }
    if header.one("sec-websocket-extensions")?.is_some() {
        return Err(invalid("WS extensions are unsupported"));
    }
    let (early_data, echo_protocol) = negotiate_server_early_data(&header, options, target)?;
    let xff_headers = header
        .fields
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| (*v).to_owned())
        .collect();
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        accept(key)
    );
    let resp_headers = if options.strict_native_wire_budget || !options.response_headers.is_empty() {
        &options.response_headers
    } else {
        &options.headers
    };
    append_headers(&mut response, resp_headers);
    if let Some(protocol) = echo_protocol {
        append_header_line(&mut response, "Sec-WebSocket-Protocol", &protocol);
    }
    response.push_str("\r\n");
    check_wire_budget(
        response.as_bytes(),
        options.strict_native_wire_budget,
        header_limit,
        max_field_count,
    )?;
    io.write_all(response.as_bytes()).await?;
    io.flush().await?;
    Ok((pre_read, early_data, terminal, xff_headers))
}

fn negotiate_server_early_data(
    header: &Header<'_>,
    options: &WsOptions,
    target: &str,
) -> io::Result<(Vec<u8>, Option<String>)> {
    let (early_data, header_echo_protocol) =
        if options.max_early_data > 0 && options.early_data_header.is_none() {
            if target.contains('#') || target.contains('?') {
                return Err(invalid("WS path-suffix mode rejects query or fragment"));
            }
            let suffix = target
                .strip_prefix(&options.path)
                .ok_or_else(|| invalid("WS Upgrade request path mismatch"))?;
            let data = if suffix.is_empty() {
                Vec::new()
            } else {
                let decoded = base64_decode(suffix, true)?;
                if decoded.len() > options.max_early_data {
                    return Err(invalid("WS path-suffix early data exceeds bound"));
                }
                decoded
            };
            (data, None)
        } else {
            if !path_matches(&options.path, target) {
                return Err(invalid("WS Upgrade request path mismatch"));
            }
            let hdr_name = options
                .early_data_header
                .as_deref()
                .unwrap_or("Sec-WebSocket-Protocol");
            let conflicts_with_literal_subprotocol = !options.literal_subprotocols.is_empty()
                && hdr_name.eq_ignore_ascii_case("sec-websocket-protocol");
            if conflicts_with_literal_subprotocol {
                (Vec::new(), None)
            } else {
                let protocol = header.one(hdr_name)?;
                let echo = if hdr_name.eq_ignore_ascii_case("sec-websocket-protocol") {
                    protocol.map(str::to_owned)
                } else {
                    None
                };
                let early = if let Some(raw_ed) = protocol {
                    let data = base64_decode(raw_ed, true)?;
                    if data.is_empty() || data.len() > options.max_early_data {
                        return Err(invalid(
                            "WS early data is empty or exceeds the receive bound",
                        ));
                    }
                    data
                } else {
                    Vec::new()
                };
                (early, echo)
            }
        };

    if !options.literal_subprotocols.is_empty() {
        let mut offered = Vec::new();
        for (name, val) in &header.fields {
            if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                for raw_tok in val.split(',') {
                    let tok = raw_tok.trim_matches([' ', '\t']);
                    if tok.is_empty() || !valid_header_name(tok) {
                        return Err(invalid("invalid token in Sec-WebSocket-Protocol offer"));
                    }
                    offered.push(tok.to_owned());
                }
            }
        }
        let selected = offered
            .into_iter()
            .find(|tok| options.literal_subprotocols.iter().any(|a| a == tok))
            .ok_or_else(|| invalid("WS subprotocol negotiation failed"))?;
        return Ok((early_data, Some(selected)));
    }

    Ok((early_data, header_echo_protocol))
}

fn append_header_line(output: &mut String, name: &str, value: &str) {
    output.push_str(name);
    output.push_str(": ");
    output.push_str(value);
    output.push_str("\r\n");
}

fn append_headers(output: &mut String, headers: &[(String, String)]) {
    for (name, value) in headers {
        append_header_line(output, name, value);
    }
}

async fn read_header<IO: AsyncRead + Unpin>(
    io: &mut IO,
    limit: usize,
) -> io::Result<(Vec<u8>, Vec<u8>, Option<StoredError>)> {
    let mut buffer = Vec::with_capacity(2048);
    let mut terminal = None;
    loop {
        if let Some(position) = buffer.windows(4).position(|part| part == b"\r\n\r\n") {
            let end = position + 4;
            check_size_with_limit(end, limit)?;
            let pre_read = buffer.split_off(end);
            return Ok((buffer, pre_read, terminal));
        }
        if let Some(error) = terminal {
            return Err(error.error());
        }
        check_size_with_limit(buffer.len().saturating_add(1), limit)?;
        let mut next = vec![0_u8; 1024];
        let (count, result) = poll_fn(|cx| {
            let mut output = ReadBuf::new(&mut next);
            match Pin::new(&mut *io).poll_read(cx, &mut output) {
                std::task::Poll::Pending if output.filled().is_empty() => std::task::Poll::Pending,
                result => std::task::Poll::Ready((output.filled().len(), result)),
            }
        })
        .await;
        match result {
            std::task::Poll::Ready(Err(error)) => terminal = Some(StoredError::new(error)),
            std::task::Poll::Ready(Ok(())) if count == 0 => {
                terminal = Some(StoredError::new(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during WS Upgrade",
                )));
            }
            _ => {}
        }
        if let Some(filled) = next.get(..count) {
            buffer.extend_from_slice(filled);
        }
    }
}

struct Header<'a> {
    first: &'a str,
    fields: Vec<(&'a str, &'a str)>,
}

impl<'a> Header<'a> {
    fn parse(input: &'a [u8], max_headers: usize, strict_line_8192: bool) -> io::Result<Self> {
        let input =
            std::str::from_utf8(input).map_err(|_| invalid("HTTP Upgrade header is not UTF-8"))?;
        let mut lines = input.split("\r\n");
        let first = lines
            .next()
            .ok_or_else(|| invalid("missing HTTP start line"))?;
        if first.is_empty()
            || first.bytes().any(|b| b < 0x20 || b == 0x7f)
            || (strict_line_8192 && first.len() + 2 > 8192)
        {
            return Err(invalid("invalid HTTP start line"));
        }
        let mut fields = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if strict_line_8192 && line.len() + 2 > 8192 {
                return Err(invalid("WS Upgrade header line exceeds 8192 bytes"));
            }
            if fields.len() == max_headers {
                return Err(invalid("too many WS Upgrade headers"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("invalid HTTP header field"))?;
            if !valid_header_name(name) || !valid_header_value(value) {
                return Err(invalid("invalid HTTP header name or value"));
            }
            fields.push((name, value.trim_matches([' ', '\t'])));
        }
        Ok(Self { first, fields })
    }

    fn one(&self, name: &str) -> io::Result<Option<&'a str>> {
        let mut values = self
            .fields
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name));
        let first = values.next().map(|(_, value)| *value);
        if values.next().is_some() {
            return Err(invalid("duplicate singleton WS Upgrade header"));
        }
        Ok(first)
    }

    fn has_token(&self, name: &str, expected: &str) -> bool {
        self.fields
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .flat_map(|(_, value)| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case(expected))
    }
}

fn validate_upgrade(header: &Header<'_>) -> io::Result<()> {
    if !header.has_token("upgrade", "websocket") || !header.has_token("connection", "upgrade") {
        return Err(invalid("WS Upgrade and Connection tokens are required"));
    }
    if header.one("transfer-encoding")?.is_some() {
        return Err(invalid("WS Upgrade cannot contain Transfer-Encoding"));
    }
    if header
        .one("content-length")?
        .is_some_and(|value| value != "0")
    {
        return Err(invalid("WS Upgrade cannot carry an HTTP body"));
    }
    Ok(())
}

pub(super) fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(super) fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

pub(super) fn protected_header(name: &str) -> bool {
    [
        "host",
        "upgrade",
        "connection",
        "content-length",
        "transfer-encoding",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
        || name.to_ascii_lowercase().starts_with("sec-websocket-")
}

pub(super) fn native_forbidden_custom_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "content-length"
            | "upgrade"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "sec-websocket-accept"
            | "sec-websocket-extensions"
    )
}

fn path_matches(expected: &str, actual: &str) -> bool {
    if !actual.starts_with('/') || actual.contains('#') {
        return false;
    }
    let (expected_path, expected_query) = expected
        .split_once('?')
        .map_or((expected, None), |(path, query)| (path, Some(query)));
    let (actual_path, actual_query) = actual.split_once('?').unwrap_or((actual, ""));
    let (Ok(expected_path), Ok(actual_path)) = (
        percent_decode(expected_path, false),
        percent_decode(actual_path, false),
    ) else {
        return false;
    };
    if expected_path != actual_path {
        return false;
    }
    match expected_query {
        None | Some("") => true,
        Some(expected) => match (query_values(expected), query_values(actual_query)) {
            (Ok(expected), Ok(actual)) => expected == actual,
            _ => false,
        },
    }
}

fn query_values(query: &str) -> io::Result<BTreeMap<Vec<u8>, Vec<Vec<u8>>>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if pair.contains(';') {
            return Err(invalid("invalid WS query separator"));
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        result
            .entry(percent_decode(key, true)?)
            .or_default()
            .push(percent_decode(value, true)?);
    }
    Ok(result)
}

fn percent_decode(value: &str, plus_space: bool) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(value.len());
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        match byte {
            b'%' => {
                let high = input.next().and_then(|b| char::from(b).to_digit(16));
                let low = input.next().and_then(|b| char::from(b).to_digit(16));
                let (Some(high), Some(low)) = (high, low) else {
                    return Err(invalid("invalid WS percent encoding"));
                };
                let Ok(decoded) = u8::try_from(high * 16 + low) else {
                    return Err(invalid("invalid WS percent encoding"));
                };
                output.push(decoded);
            }
            b'+' if plus_space => output.push(b' '),
            byte => output.push(byte),
        }
    }
    Ok(output)
}

fn host_matches(expected: &str, actual: &str) -> bool {
    let Some((actual_host, actual_port)) = host_authority(actual) else {
        return false;
    };
    if expected.is_empty() {
        return true;
    }
    let Some((expected_host, expected_port)) = host_authority(expected) else {
        return false;
    };
    if expected_port.is_some() && expected_port != actual_port {
        return false;
    }
    match (
        expected_host.parse::<std::net::IpAddr>(),
        actual_host.parse::<std::net::IpAddr>(),
    ) {
        (Ok(expected), Ok(actual)) => expected == actual,
        _ => expected_host.eq_ignore_ascii_case(&actual_host),
    }
}

pub(super) fn valid_host(value: &str) -> bool {
    host_authority(value).is_some()
}

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

fn host_authority(value: &str) -> Option<(String, Option<u16>)> {
    if value.is_empty() || value.contains('@') {
        return None;
    }
    let _ = value.parse::<http::uri::Authority>().ok()?;
    if let Some(after_open) = value.strip_prefix('[') {
        let (inside, tail) = after_open.split_once(']')?;
        inside.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(parse_nonzero_ascii_port(tail.strip_prefix(':')?)?)
        };
        return Some((inside.to_owned(), port));
    }
    if value.contains(['[', ']']) {
        return None;
    }
    if let Some((host, port_str)) = value.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_nonzero_ascii_port(port_str)?;
        return Some((host.to_owned(), Some(port)));
    }
    Some((value.to_owned(), None))
}

fn accept(key: &str) -> String {
    let mut material = Vec::with_capacity(key.len() + GUID.len());
    material.extend_from_slice(key.as_bytes());
    material.extend_from_slice(GUID.as_bytes());
    base64_encode(
        digest(&SHA1_FOR_LEGACY_USE_ONLY, &material).as_ref(),
        false,
        true,
    )
}

pub(super) fn random(output: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(output)
        .map_err(|_| io::Error::other("WS secure random failed"))
}

pub(super) fn base64_encode(input: &[u8], url: bool, padded: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let Some(&b0) = chunk.first() else {
            continue;
        };
        let bits = (u32::from(b0) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for index in 0..4 {
            if index < chunk.len() + 1 {
                let idx = ((bits >> (18 - 6 * index)) & 63) as usize;
                if let Some(&ch) = alphabet.get(idx) {
                    output.push(char::from(ch));
                }
            } else if padded {
                output.push('=');
            }
        }
    }
    output
}

fn base64_decode(input: &str, url_compatible: bool) -> io::Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    let length = bytes.iter().position(|b| *b == b'=').unwrap_or(bytes.len());
    let (data_bytes, pad_bytes) = bytes
        .split_at_checked(length)
        .ok_or_else(|| invalid("invalid WS base64 data"))?;
    if pad_bytes.iter().any(|b| *b != b'=')
        || pad_bytes.len() > 2
        || length % 4 == 1
        || (!url_compatible && !bytes.len().is_multiple_of(4))
        || (!pad_bytes.is_empty() && !bytes.len().is_multiple_of(4))
    {
        return Err(invalid("invalid WS base64 data"));
    }
    let mut output = Vec::with_capacity(length * 3 / 4);
    let mut bits = 0_u32;
    let mut count = 0_u32;
    for byte in data_bytes {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if url_compatible => 62,
            b'_' if url_compatible => 63,
            _ => return Err(invalid("invalid WS base64 alphabet")),
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count).to_le_bytes()[0]);
            bits &= (1 << count) - 1;
        }
    }
    if bits != 0 {
        return Err(invalid("noncanonical WS base64 trailing bits"));
    }
    Ok(output)
}

fn check_size_with_limit(length: usize, limit: usize) -> io::Result<()> {
    if length > limit {
        Err(invalid("WS Upgrade header exceeds size limit"))
    } else {
        Ok(())
    }
}

fn check_wire_budget(
    wire: &[u8],
    strict: bool,
    limit: usize,
    max_headers: usize,
) -> io::Result<()> {
    check_size_with_limit(wire.len(), limit)?;
    if strict {
        Header::parse(wire, max_headers, true)?;
    }
    Ok(())
}
pub(super) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn cancelled() -> io::Error {
    super::cancelled_error()
}
fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "WS absolute Upgrade deadline expired",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accept_rfc_vector_and_base64() {
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        for length in 0_u8..80 {
            let data: Vec<_> = (0..length).collect();
            for url in [false, true] {
                assert_eq!(
                    base64_decode(&base64_encode(&data, url, !url), url).unwrap(),
                    data
                );
            }
        }
        assert!(base64_decode("AB", true).is_err());
        assert!(base64_decode("a===", true).is_err());
    }

    fn parse_test_header(raw: &[u8]) -> Header<'_> {
        Header::parse(raw, 64, false).expect("valid HTTP request header")
    }

    #[test]
    fn literal_subprotocols_coexist_with_path_suffix_and_custom_header_early_data() {
        let payload = b"hello-ws-early-data";
        let encoded = base64_encode(payload, true, false);

        // Positive 1: literal Sec-WebSocket-Protocol + path-suffix early data (`early_data_header: None`).
        let opts_suffix = WsOptions {
            path: "/ws/".to_owned(),
            max_early_data: 2048,
            early_data_header: None,
            literal_subprotocols: vec!["chat".to_owned(), "binary".to_owned()],
            ..WsOptions::default()
        };
        let target = format!("/ws/{encoded}");
        let raw_hdr = format!(
            "GET {target} HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: other, chat\r\n\r\n"
        );
        let hdr = parse_test_header(raw_hdr.as_bytes());
        let (early, proto) = negotiate_server_early_data(&hdr, &opts_suffix, &target)
            .expect("path-suffix early data + literal subprotocol must succeed");
        assert_eq!(early, payload);
        assert_eq!(proto.as_deref(), Some("chat"));

        // Positive 2: literal Sec-WebSocket-Protocol + custom earlyDataHeaderName.
        let opts_custom = WsOptions {
            path: "/ws".to_owned(),
            max_early_data: 2048,
            early_data_header: Some("X-Early-Data".to_owned()),
            literal_subprotocols: vec!["binary".to_owned()],
            ..WsOptions::default()
        };
        let raw_hdr2 = format!(
            "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nX-Early-Data: {encoded}\r\n\r\n"
        );
        let hdr2 = parse_test_header(raw_hdr2.as_bytes());
        let (early2, proto2) = negotiate_server_early_data(&hdr2, &opts_custom, "/ws")
            .expect("custom early-data header + literal subprotocol must succeed");
        assert_eq!(early2, payload);
        assert_eq!(proto2.as_deref(), Some("binary"));

        // Positive 3: literal Sec-WebSocket-Protocol with max_early_data == 0 still negotiates subprotocol.
        let opts_no_ed = WsOptions {
            path: "/ws".to_owned(),
            max_early_data: 0,
            literal_subprotocols: vec!["chat".to_owned()],
            ..WsOptions::default()
        };
        let raw_hdr3 = "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
        let hdr3 = parse_test_header(raw_hdr3.as_bytes());
        let (early3, proto3) = negotiate_server_early_data(&hdr3, &opts_no_ed, "/ws")
            .expect("literal subprotocol with max_early_data=0 must succeed");
        assert_eq!(early3, b"");
        assert_eq!(proto3.as_deref(), Some("chat"));

        // Negative 1: valid path-suffix early data but mismatched Sec-WebSocket-Protocol MUST fail.
        let bad_proto_hdr = format!(
            "GET {target} HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: unknown\r\n\r\n"
        );
        let hdr_bad_proto = parse_test_header(bad_proto_hdr.as_bytes());
        assert!(
            negotiate_server_early_data(&hdr_bad_proto, &opts_suffix, &target).is_err(),
            "mismatched literal subprotocol must be rejected even when early data is valid"
        );

        // Negative 2: matching subprotocol but oversized custom-header early data MUST fail.
        let mut opts_small = opts_custom.clone();
        opts_small.max_early_data = 4;
        assert!(
            negotiate_server_early_data(&hdr2, &opts_small, "/ws").is_err(),
            "oversized custom-header early data must be rejected even when subprotocol matches"
        );
    }

    #[test]
    fn valid_host_rejects_malformed_ports_ipv6_suffixes_and_userinfo() {
        for ok in [
            "example.com",
            "example.com:443",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:8443",
        ] {
            assert!(valid_host(ok), "expected valid_host({ok:?}) == true");
        }
        for bad in [
            "",
            ":443",
            "user@example.com",
            "user@example.com:443",
            "example.com:0",
            "example.com:65536",
            "example.com:abc",
            "example.com:+443",
            "example.com:",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:+443",
            "[::1]garbage",
            "[::1]garbage:443",
            "[not-ipv6]",
        ] {
            assert!(!valid_host(bad), "expected valid_host({bad:?}) == false");
        }
    }
}
