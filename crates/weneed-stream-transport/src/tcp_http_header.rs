// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Legacy TCP HTTP header framing (`transport.type: "tcp"`, `header.type: "http"`).

use std::fmt::Write as _;
use std::io;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::TcpHttpHeaderPlan;

use weneed_platform_net::prefixed_io::PrefixedIo;

const MAX_LINE_BYTES: usize = 8192;
const MAX_TOTAL_BYTES: usize = 32_768;
const MAX_HEADERS: usize = 64;

const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

struct HttpHead<'a> {
    start: &'a str,
    fields: Vec<(&'a str, &'a str)>,
}

impl<'a> HttpHead<'a> {
    fn parse(raw: &'a [u8]) -> io::Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| invalid("TCP HTTP header is not valid UTF-8"))?;
        let mut lines = text.split("\r\n");
        let start = lines
            .next()
            .ok_or_else(|| invalid("missing TCP HTTP start line"))?;
        if start.is_empty()
            || start.len() + 2 > MAX_LINE_BYTES
            || start.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(invalid("invalid or oversized TCP HTTP start line"));
        }
        let mut fields = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if line.len() + 2 > MAX_LINE_BYTES {
                return Err(invalid("TCP HTTP header line exceeds 8192 bytes"));
            }
            if fields.len() >= MAX_HEADERS {
                return Err(invalid("TCP HTTP header exceeds 64 fields"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("malformed TCP HTTP header line"))?;
            if name.is_empty()
                || !name.bytes().all(is_token_byte)
                || !value
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
            {
                return Err(invalid("invalid TCP HTTP header name or value"));
            }
            fields.push((name, value.trim_matches([' ', '\t'])));
        }
        Ok(Self { start, fields })
    }

    fn one(&self, name: &str) -> io::Result<Option<&'a str>> {
        let mut matches = self
            .fields
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v);
        let first = matches.next();
        if matches.next().is_some() {
            return Err(invalid("duplicate singleton HTTP header"));
        }
        Ok(first)
    }

    fn matches_configured_headers(&self, required: &[(String, Vec<String>)]) -> bool {
        required.iter().all(|(req_name, allowed)| {
            self.fields
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(req_name))
                .any(|(_, val)| allowed.iter().any(|candidate| candidate == val))
        })
    }
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub async fn client_exchange<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    plan: &TcpHttpHeaderPlan,
) -> io::Result<Bytes> {
    let req = plan.request();
    let path = pick_random(req.paths())
        .ok_or_else(|| invalid("TCP HTTP client path list is empty"))?;
    let host = if req.hosts().is_empty() {
        None
    } else {
        Some(pick_random(req.hosts()).ok_or_else(|| invalid("TCP HTTP host list is empty"))?)
    };

    let mut wire = String::with_capacity(256);
    let start_line_begin = wire.len();
    let _ = write!(wire, "{} {} HTTP/{}\r\n", req.method(), path, req.version());
    if wire.len() - start_line_begin > MAX_LINE_BYTES {
        return Err(invalid("TCP HTTP request line exceeds 8192 bytes"));
    }

    let mut field_count = 0usize;
    if let Some(host) = host {
        push_header_line(&mut wire, &mut field_count, "Host", host)?;
    }
    push_header_line(&mut wire, &mut field_count, "Connection", "keep-alive")?;
    for (name, values) in req.headers() {
        for value in values {
            push_header_line(&mut wire, &mut field_count, name, value)?;
        }
    }
    wire.push_str("\r\n");
    if wire.len() > MAX_TOTAL_BYTES {
        return Err(invalid("TCP HTTP request header block exceeds 32768 bytes"));
    }

    io.write_all(wire.as_bytes()).await?;
    io.flush().await?;

    let (head_bytes, overread) = read_head(io).await?;
    let head = HttpHead::parse(&head_bytes)?;
    let mut parts = head.start.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("");
    let expected_resp = plan.response();
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || status != expected_resp.status_text() {
        return Err(invalid("TCP HTTP peer returned unexpected status line"));
    }
    if !head.matches_configured_headers(expected_resp.headers()) {
        return Err(invalid("TCP HTTP peer response headers mismatch"));
    }
    Ok(overread)
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub async fn accept_server<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    plan: &TcpHttpHeaderPlan,
) -> io::Result<PrefixedIo<IO>> {
    let (head_bytes, overread) = read_head(&mut io).await?;
    if let Err(err) = validate_client_head(&head_bytes, plan) {
        let _ = io.write_all(BAD_REQUEST).await;
        let _ = io.flush().await;
        return Err(err);
    }

    let resp = plan.response();
    let mut wire = String::with_capacity(256);
    let _ = write!(
        wire,
        "HTTP/{} {} {}\r\n",
        resp.version(),
        resp.status_text(),
        resp.reason()
    );
    if wire.len() > MAX_LINE_BYTES {
        return Err(invalid("TCP HTTP response line exceeds 8192 bytes"));
    }
    let mut field_count = 0usize;
    push_header_line(&mut wire, &mut field_count, "Connection", "keep-alive")?;
    push_header_line(&mut wire, &mut field_count, "Transfer-Encoding", "chunked")?;
    for (name, values) in resp.headers() {
        for value in values {
            push_header_line(&mut wire, &mut field_count, name, value)?;
        }
    }
    wire.push_str("\r\n");
    if wire.len() > MAX_TOTAL_BYTES {
        return Err(invalid("TCP HTTP response header block exceeds 32768 bytes"));
    }

    io.write_all(wire.as_bytes()).await?;
    io.flush().await?;
    Ok(PrefixedIo {
        io,
        prefix: overread,
    })
}

fn validate_client_head(raw: &[u8], plan: &TcpHttpHeaderPlan) -> io::Result<()> {
    let head = HttpHead::parse(raw)?;
    let req = plan.request();
    let mut parts = head.start.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || method != req.method()
        || version.strip_prefix("HTTP/") != Some(req.version())
        || !req.paths().iter().any(|allowed| allowed == target)
    {
        return Err(invalid("TCP HTTP request line mismatch"));
    }
    if !req.hosts().is_empty() {
        let host = head
            .one("host")?
            .ok_or_else(|| invalid("TCP HTTP Host header missing"))?;
        if !req
            .hosts()
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
        {
            return Err(invalid("TCP HTTP Host mismatch"));
        }
    }
    if !head.matches_configured_headers(req.headers()) {
        return Err(invalid("TCP HTTP request headers mismatch"));
    }
    Ok(())
}

async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(Vec<u8>, Bytes)> {
    let mut buffer = Vec::with_capacity(2048);
    let mut chunk = vec![0u8; 1024];
    loop {
        let start = buffer.len().saturating_sub(3);
        let count = io.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during TCP HTTP header exchange",
            ));
        }
        if let Some(slice) = chunk.get(..count) {
            buffer.extend_from_slice(slice);
        }
        if let Some(pos) = buffer
            .get(start..)
            .and_then(|tail| tail.windows(4).position(|w| w == b"\r\n\r\n"))
        {
            let end = start + pos + 4;
            if end > MAX_TOTAL_BYTES {
                return Err(invalid("TCP HTTP header block exceeds 32768 bytes"));
            }
            let overread = buffer.split_off(end).into();
            return Ok((buffer, overread));
        }
        if buffer.len() >= MAX_TOTAL_BYTES {
            return Err(invalid("TCP HTTP header block exceeds 32768 bytes"));
        }
    }
}

fn push_header_line(
    wire: &mut String,
    field_count: &mut usize,
    name: &str,
    value: &str,
) -> io::Result<()> {
    *field_count += 1;
    if *field_count > MAX_HEADERS {
        return Err(invalid("TCP HTTP header exceeds 64 fields"));
    }
    let before = wire.len();
    let _ = writeln!(wire, "{name}: {value}\r");
    if wire.len() - before > MAX_LINE_BYTES {
        return Err(invalid("TCP HTTP header line exceeds 8192 bytes"));
    }
    Ok(())
}

fn pick_random<T>(items: &[T]) -> Option<&T> {
    if items.is_empty() {
        return None;
    }
    if items.len() == 1 {
        return items.first();
    }
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return items.first();
    }
    let idx = usize::try_from(u64::from_le_bytes(bytes) % (items.len() as u64)).unwrap_or(0);
    items.get(idx)
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
