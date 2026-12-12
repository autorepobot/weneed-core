// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP/1.1 handshake for a VLESS byte stream.

use std::fmt::Write as _;
use std::io;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::uri::{Authority, PathAndQuery};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{HttpUpgradeEarlyData, HttpUpgradeEarlyDataPlacement, HttpUpgradePlan};

use crate::prefixed_io::PrefixedIo;

const HEADER_LIMIT: usize = 32 * 1024;
const FIELD_LIMIT: usize = 128;
const SWITCHING: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";

#[derive(Clone)]
pub struct Client {
    pub plan: HttpUpgradePlan,
    pub host: String,
}

impl Client {
    /// Returns the number of initial bytes sent and any bytes read beyond the 101.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn exchange<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: &mut IO,
        initial: &[u8],
    ) -> io::Result<(usize, Bytes)> {
        let mut request = String::new();
        let (encoded, placement, carried) = encoded_prefix(self.plan.early_data(), initial);
        let (path, query) = split_target(self.plan.target());
        let path_suffix = if matches!(placement, Some(HttpUpgradeEarlyDataPlacement::PathSuffix)) {
            encoded.as_str()
        } else {
            ""
        };
        let _ = write!(request, "GET {path}{path_suffix}");
        if let Some(query) = query {
            let _ = write!(request, "?{query}");
        }
        let _ = write!(
            request,
            " HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
            self.host,
        );
        if let Some(HttpUpgradeEarlyDataPlacement::Header(name)) = placement {
            let _ = write!(request, "{name}: {encoded}\r\n");
        }
        append_outbound_headers(&mut request, &self.plan);
        if self.plan.is_native() {
            if request.len() > HEADER_LIMIT {
                return Err(invalid("HTTPUpgrade request exceeds 32 KiB"));
            }
            Head::parse(request.as_bytes(), 64, true)?;
        }
        io.write_all(request.as_bytes()).await?;
        let sent = if self.plan.is_native() {
            if self.plan.early_data().is_none() && self.plan.pipelined_early_data_max() > 0 {
                let n = initial.len().min(self.plan.pipelined_early_data_max());
                if let Some(prefix) = initial.get(..n)
                    && !prefix.is_empty()
                {
                    io.write_all(prefix).await?;
                }
                n
            } else {
                carried
            }
        } else if self.plan.fast_open() {
            if let Some(rest) = initial.get(carried..) {
                io.write_all(rest).await?;
            }
            initial.len()
        } else {
            carried
        };
        io.flush().await?;

        let (header, prefix) = read_head(io).await?;
        let header = Head::parse(
            &header,
            if self.plan.is_native() { 64 } else { FIELD_LIMIT },
            self.plan.is_native(),
        )?;
        let mut status = header.start.splitn(3, ' ');
        if status.next() != Some("HTTP/1.1") || status.next() != Some("101") {
            return Err(invalid("HTTPUpgrade peer did not return HTTP/1.1 101"));
        }
        header.validate_switch()?;
        Ok((sent, prefix))
    }
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
    io: IO,
    plan: &HttpUpgradePlan,
) -> io::Result<PrefixedIo<IO>> {
    accept_with_xff(io, plan).await.map(|(stream, _)| stream)
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub async fn accept_with_xff<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    plan: &HttpUpgradePlan,
) -> io::Result<(PrefixedIo<IO>, Vec<String>)> {
    let (request, overread) = read_head(&mut io).await?;
    match validate_request(&request, plan) {
        Ok((early, accept_key, xff_headers)) => {
            let mut response = SWITCHING.to_owned();
            if let Some(accept_key) = accept_key {
                let _ = write!(response, "Sec-WebSocket-Accept: {accept_key}\r\n");
            }
            append_inbound_response_headers(&mut response, plan);
            if plan.is_native() {
                if response.len() > HEADER_LIMIT {
                    return Err(invalid("HTTPUpgrade response exceeds 32 KiB"));
                }
                Head::parse(response.as_bytes(), 64, true)?;
            }
            io.write_all(response.as_bytes()).await?;
            io.flush().await?;
            let prefix = if early.is_empty() {
                overread
            } else {
                let mut prefix = early;
                prefix.extend_from_slice(&overread);
                prefix.into()
            };
            Ok((PrefixedIo { io, prefix }, xff_headers))
        }
        Err(error) => {
            // Preserve the request error even if the peer has already closed.
            let _ = io
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            let _ = io.flush().await;
            Err(error)
        }
    }
}

fn encoded_prefix<'a>(
    early: Option<&'a HttpUpgradeEarlyData>,
    initial: &[u8],
) -> (String, Option<&'a HttpUpgradeEarlyDataPlacement>, usize) {
    let Some(early) = early.filter(|_| !initial.is_empty()) else {
        return (String::new(), None, 0);
    };
    let size = initial.len().min(early.max_bytes());
    let payload = initial.get(..size).unwrap_or(initial);
    let encoded = if early.padded() {
        Base64Url::encode_string(payload)
    } else {
        Base64UrlUnpadded::encode_string(payload)
    };
    (encoded, Some(early.placement()), size)
}

fn validate_request(
    input: &[u8],
    plan: &HttpUpgradePlan,
) -> io::Result<(Vec<u8>, Option<String>, Vec<String>)> {
    let header = Head::parse(
        input,
        if plan.is_native() { 64 } else { FIELD_LIMIT },
        plan.is_native(),
    )?;
    let mut line = header.start.split(' ');
    let method = line.next();
    let target = line.next().unwrap_or("");
    if method != Some("GET")
        || line.next() != Some("HTTP/1.1")
        || line.next().is_some()
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.contains('#')
        || target.parse::<PathAndQuery>().is_err()
    {
        return Err(invalid(
            "HTTPUpgrade requires GET with an HTTP/1.1 origin-form target",
        ));
    }
    header.validate_switch()?;
    let host = header
        .one("host")?
        .ok_or_else(|| invalid("missing HTTPUpgrade Host"))?;
    if host.contains('@') || host.parse::<Authority>().is_err() {
        return Err(invalid("HTTPUpgrade Host mismatch"));
    }
    let host_ok = if plan.is_native() {
        if plan.hosts().is_empty() {
            plan.host()
                .is_none_or(|expected| host_matches_authority(expected, host))
        } else {
            plan.hosts()
                .iter()
                .any(|allowed| host_matches_authority(allowed, host))
        }
    } else {
        plan.host()
            .is_none_or(|expected| expected.eq_ignore_ascii_case(host))
    };
    if !host_ok {
        return Err(invalid("HTTPUpgrade Host mismatch"));
    }
    if plan.is_native()
        && !plan.request_headers().is_empty()
        && !plan.request_headers().iter().all(|(req_name, allowed)| {
            header
                .values(req_name)
                .any(|val| allowed.iter().any(|candidate| candidate == val))
        })
    {
        return Err(invalid("HTTPUpgrade requestHeaders mismatch"));
    }
    let (actual_path, actual_query) = split_target(target);
    let (path, query) = split_target(plan.target());
    if query.is_some_and(|expected| Some(expected) != actual_query) {
        return Err(invalid("HTTPUpgrade query mismatch"));
    }
    let early = read_early(
        &header,
        path,
        actual_path,
        plan.early_data(),
        plan.accept_flexible_base64(),
    )?;
    let accept_key = header
        .one("sec-websocket-key")?
        .map(websocket_accept)
        .transpose()?;
    let xff_headers = header
        .values("x-forwarded-for")
        .map(str::to_owned)
        .collect();
    Ok((early, accept_key, xff_headers))
}

fn read_early(
    header: &Head<'_>,
    path: &str,
    actual_path: &str,
    early: Option<&HttpUpgradeEarlyData>,
    flexible_base64: bool,
) -> io::Result<Vec<u8>> {
    let Some(early) = early else {
        if path == actual_path {
            return Ok(Vec::new());
        }
        return Err(invalid("HTTPUpgrade path mismatch"));
    };
    let encoded = match early.placement() {
        HttpUpgradeEarlyDataPlacement::PathSuffix => actual_path
            .strip_prefix(path)
            .ok_or_else(|| invalid("HTTPUpgrade path mismatch"))?,
        HttpUpgradeEarlyDataPlacement::Header(name) => {
            if path != actual_path {
                return Err(invalid("HTTPUpgrade path mismatch"));
            }
            let Some(val) = header.one(name)? else {
                return Ok(Vec::new());
            };
            val
        }
    };
    if encoded.len() > early.max_bytes().div_ceil(3) * 4 {
        return Err(invalid("HTTPUpgrade early data exceeds the receive bound"));
    }
    let decoded = if flexible_base64 {
        Base64Url::decode_vec(encoded).or_else(|_| Base64UrlUnpadded::decode_vec(encoded))
    } else if early.padded() {
        Base64Url::decode_vec(encoded)
    } else {
        Base64UrlUnpadded::decode_vec(encoded)
    }
    .map_err(|_| invalid("invalid HTTPUpgrade early-data encoding"))?;
    if decoded.len() > early.max_bytes() {
        return Err(invalid("HTTPUpgrade early data exceeds the receive bound"));
    }
    Ok(decoded)
}

fn websocket_accept(key: &str) -> io::Result<String> {
    // Xray's HTTPUpgrade dialer uses a WebSocket key in the HTTP exchange.
    // After 101 both sides still use the raw VLESS byte stream.
    if key.len() != 24 || !Base64::decode_vec(key).is_ok_and(|bytes| bytes.len() == 16) {
        return Err(invalid("invalid HTTPUpgrade Sec-WebSocket-Key"));
    }
    let material = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Ok(Base64::encode_string(
        digest(&SHA1_FOR_LEGACY_USE_ONLY, material.as_bytes()).as_ref(),
    ))
}

fn append_outbound_headers(output: &mut String, plan: &HttpUpgradePlan) {
    if plan.is_native() {
        for (name, value) in plan.ordered_headers() {
            let _ = write!(output, "{name}: {value}\r\n");
        }
    } else {
        for (name, value) in plan.headers() {
            let _ = write!(output, "{name}: {value}\r\n");
        }
    }
    output.push_str("\r\n");
}

fn append_inbound_response_headers(output: &mut String, plan: &HttpUpgradePlan) {
    if plan.is_native() {
        for (name, value) in plan.response_headers() {
            let _ = write!(output, "{name}: {value}\r\n");
        }
    } else {
        for (name, value) in plan.headers() {
            let _ = write!(output, "{name}: {value}\r\n");
        }
    }
    output.push_str("\r\n");
}

#[must_use]
pub fn host_matches_authority(expected: &str, actual: &str) -> bool {
    let Some((actual_host, actual_port)) = parse_host_authority(actual) else {
        return false;
    };
    let Some((expected_host, expected_port)) = parse_host_authority(expected) else {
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

fn parse_host_authority(value: &str) -> Option<(String, Option<u16>)> {
    if value.is_empty() || value.contains('@') {
        return None;
    }
    let authority = value.parse::<Authority>().ok()?;
    let host = authority.host().trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let has_port = if value.starts_with('[') {
        value.split_once(']')?.1.starts_with(':')
    } else {
        value.contains(':')
    };
    let port = authority.port_u16();
    if has_port && port.is_none() {
        return None;
    }
    Some((host.to_owned(), port))
}

fn split_target(target: &str) -> (&str, Option<&str>) {
    target
        .split_once('?')
        .map_or((target, None), |(path, query)| (path, Some(query)))
}

async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(Vec<u8>, Bytes)> {
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = vec![0u8; 1024];
    loop {
        let start = bytes.len().saturating_sub(3);
        let count = io.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during HTTPUpgrade",
            ));
        }
        if let Some(slice) = chunk.get(..count) {
            bytes.extend_from_slice(slice);
        }
        if let Some(position) = bytes
            .get(start..)
            .and_then(|tail| tail.windows(4).position(|window| window == b"\r\n\r\n"))
        {
            let end = start + position + 4;
            if end <= HEADER_LIMIT {
                let prefix = bytes.split_off(end).into();
                return Ok((bytes, prefix));
            }
        }
        if bytes.len() >= HEADER_LIMIT {
            return Err(invalid("HTTPUpgrade header exceeds 32 KiB"));
        }
    }
}

struct Head<'a> {
    start: &'a str,
    fields: Vec<(&'a str, &'a str)>,
}

impl<'a> Head<'a> {
    fn parse(input: &'a [u8], max_fields: usize, strict_line_8192: bool) -> io::Result<Self> {
        let input =
            std::str::from_utf8(input).map_err(|_| invalid("invalid HTTPUpgrade header"))?;
        let mut lines = input.split("\r\n");
        let start = lines.next().unwrap_or_default();
        if start.is_empty()
            || (strict_line_8192 && start.len() + 2 > 8192)
            || !start.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(invalid("invalid HTTPUpgrade start line"));
        }
        let mut fields = Vec::new();
        for line in lines.take_while(|line| !line.is_empty()) {
            if strict_line_8192 && line.len() + 2 > 8192 {
                return Err(invalid("HTTPUpgrade header line exceeds 8192 bytes"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("invalid HTTPUpgrade field"))?;
            if fields.len() >= max_fields
                || http::HeaderName::from_bytes(name.as_bytes()).is_err()
                || !value
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
            {
                return Err(invalid("invalid or excessive HTTPUpgrade fields"));
            }
            fields.push((name, value.trim_matches([' ', '\t'])));
        }
        Ok(Self { start, fields })
    }

    fn values(&self, name: &str) -> impl Iterator<Item = &'a str> {
        self.fields
            .iter()
            .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    fn one(&self, name: &str) -> io::Result<Option<&'a str>> {
        let mut values = self.values(name);
        let first = values.next();
        if values.next().is_some() {
            return Err(invalid("duplicate singleton HTTPUpgrade field"));
        }
        Ok(first)
    }

    fn token(&self, name: &str, expected: &str) -> bool {
        self.values(name)
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case(expected))
    }

    fn validate_switch(&self) -> io::Result<()> {
        if !self.token("connection", "upgrade") || !self.token("upgrade", "websocket") {
            return Err(invalid(
                "HTTPUpgrade requires Connection: Upgrade and Upgrade: websocket",
            ));
        }
        if self.one("transfer-encoding")?.is_some()
            || self
                .one("content-length")?
                .is_some_and(|length| length != "0")
        {
            return Err(invalid("HTTPUpgrade cannot carry an HTTP message body"));
        }
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::parse_native_config_json;

    fn inbound_plan(settings: &serde_json::Value) -> HttpUpgradePlan {
        let core = parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-up",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 26110},
                    "settings": {"users": [{"uuid": "00000000-3412-4000-8000-000000000001"}]},
                    "transport": {"type": "httpupgrade", "settings": settings}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        core.inbounds()[0]
            .stream()
            .unwrap()
            .http_upgrade()
            .unwrap()
            .clone()
    }

    fn outbound_plan(settings: &serde_json::Value) -> HttpUpgradePlan {
        let core = parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 26111},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "out-up",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 26112},
                    "settings": {"uuid": "00000000-3412-4000-8000-000000000001"},
                    "transport": {"type": "httpupgrade", "settings": settings}
                }],
                "route": {"final": "out-up"}
            })
            .to_string(),
        )
        .unwrap();
        core.outbounds()[0]
            .stream()
            .unwrap()
            .http_upgrade()
            .unwrap()
            .clone()
    }

    #[tokio::test]
    async fn http_upgrade_early_header_precedes_body_read_with_request() {
        let (mut client, server) = tokio::io::duplex(4096);
        let options = inbound_plan(&serde_json::json!({
            "path": "/u",
            "host": "up.test",
            "maxEarlyDataBytes": 9,
            "earlyDataHeaderName": "X-Early"
        }));
        client.write_all(b"GET /u HTTP/1.1\r\nHost: up.test\r\nConnection: keep-alive, UpGrAdE\r\nUpgrade: WebSocket\r\nX-Early: AP8=\r\n\r\n\x01\x02\x03").await.unwrap();
        let mut stream = accept(server, &options).await.unwrap();
        let mut initial = [0; 5];
        stream.read_exact(&mut initial).await.unwrap();
        assert_eq!(initial, [0, 255, 1, 2, 3]);
        let (response, _) = read_head(&mut client).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 101 "));
    }

    #[tokio::test]
    async fn http_upgrade_client_keeps_raw_bytes_read_with_101() {
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let client = Client {
            plan: outbound_plan(&serde_json::json!({"path": "/u", "maxEarlyDataBytes": 2048})),
            host: "up.test".to_owned(),
        };
        let peer = async {
            let (_, prefix) = read_head(&mut server_io).await.unwrap();
            assert_eq!(prefix.as_ref(), b"\x00\x01\xff");
            server_io.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\0\0first").await.unwrap();
        };
        let (outcome, ()) = tokio::join!(client.exchange(&mut client_io, b"\x00\x01\xff"), peer);
        let (sent, prefix) = outcome.unwrap();
        assert_eq!(sent, 3);
        assert_eq!(prefix.as_ref(), b"\0\0first");
    }

    #[tokio::test]
    async fn http_upgrade_rejects_incomplete_status_and_oversized_head() {
        let mut incomplete = &b"HTTP/1.1 101 Switching Protocols\r\n"[..];
        assert_eq!(
            read_head(&mut incomplete).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let huge = vec![b'a'; HEADER_LIMIT];
        let err = read_head(&mut huge.as_slice()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn http_upgrade_rejects_body_framing_or_duplicate_host() {
        let options = inbound_plan(&serde_json::json!({"host": "up.test"}));
        let base =
            "GET / HTTP/1.1\r\nHost: up.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
        for field in [
            "Content-Length: 9",
            "Transfer-Encoding: chunked",
            "hOsT: up.test",
        ] {
            let request = format!("{base}{field}\r\n\r\n");
            assert!(
                validate_request(request.as_bytes(), &options).is_err(),
                "{field}"
            );
        }
    }
}
