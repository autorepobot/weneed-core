// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::Instant;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{NativeRemoteGroupPlan, NativeRemoteTlsPlan, TlsVersions};
use weneed_reality_server_flight::CancellationToken;

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::h2_client_receive_windows::apply_client_receive_windows;
use crate::reality_async::RustlsAsyncStream;
use crate::PlatformNetwork;

use super::detour_dial::dial_hop;
use super::{
    AbortOnDrop, CachedFetchMetadata, ConnectedStream, FetchError, HttpCarrier,
    MAX_RESPONSE_HEADER_BYTES, ParsedHttpUrl, PreparedDetour,
};

pub(super) struct Http1Response {
    pub(super) status: u16,
    pub(super) location: Option<String>,
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
    pub(super) body: Vec<u8>,
}

pub(super) struct HttpExchangeCtx<'a> {
    pub(super) url: &'a ParsedHttpUrl,
    pub(super) group: &'a NativeRemoteGroupPlan,
    pub(super) is_initial_origin: bool,
    pub(super) conditional: Option<&'a CachedFetchMetadata<'a>>,
    pub(super) max_body_bytes: u64,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
}

fn build_h2_request(ctx: &HttpExchangeCtx<'_>) -> Result<http::Request<()>, FetchError> {
    let mut builder = http::Request::builder()
        .method(http::Method::GET)
        .uri(&ctx.url.canonical)
        .header("accept-encoding", "identity");

    let mut has_ua = false;
    if ctx.is_initial_origin {
        for (name, values) in ctx.group.headers.iter() {
            let name_str: &str = name;
            if name_str.eq_ignore_ascii_case("host")
                || name_str.eq_ignore_ascii_case("connection")
                || name_str.eq_ignore_ascii_case("accept-encoding")
                || name_str.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            if name_str.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            for val in values {
                let val_str: &str = val;
                builder = builder.header(name_str, val_str);
            }
        }
    }
    if !has_ua {
        builder = builder.header("user-agent", ctx.group.default_user_agent.as_ref());
    }
    if let Some(cond) = ctx.conditional {
        if let Some(etag) = cond.etag {
            builder = builder.header("if-none-match", etag);
        }
        if let Some(lm) = cond.last_modified {
            builder = builder.header("if-modified-since", lm);
        }
    }
    builder
        .body(())
        .map_err(|_| FetchError::MalformedResponse("failed to construct HTTP/2 request"))
}

fn parse_h2_content_length(headers: &http::HeaderMap) -> Result<Option<u64>, FetchError> {
    let mut content_length: Option<u64> = None;
    for raw_len in headers.get_all(http::header::CONTENT_LENGTH) {
        let s = raw_len
            .to_str()
            .map_err(|_| FetchError::MalformedResponse("invalid Content-Length"))?;
        let parsed = s
            .trim()
            .parse::<u64>()
            .map_err(|_| FetchError::MalformedResponse("invalid Content-Length"))?;
        if content_length.is_some_and(|prev| prev != parsed) {
            return Err(FetchError::MalformedResponse(
                "conflicting Content-Length headers",
            ));
        }
        content_length = Some(parsed);
    }
    Ok(content_length)
}

async fn read_h2_body(
    mut body_stream: h2::RecvStream,
    content_length: Option<u64>,
    max_body_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, FetchError> {
    if let Some(len) = content_length
        && len > max_body_bytes
    {
        return Err(FetchError::ResponseTooLarge);
    }
    let cap_hint = content_length
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(1024 * 1024));
    let mut body = Vec::with_capacity(cap_hint);
    while let Some(chunk_res) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => return Err(FetchError::TimedOut),
        next = body_stream.data() => next,
    } {
        let chunk = chunk_res
            .map_err(|_| FetchError::MalformedResponse("HTTP/2 stream error reading body"))?;
        let new_len = (body.len() as u64).saturating_add(chunk.len() as u64);
        if new_len > max_body_bytes {
            return Err(FetchError::ResponseTooLarge);
        }
        if let Some(expected) = content_length
            && new_len > expected
        {
            return Err(FetchError::MalformedResponse(
                "excess HTTP/2 body past Content-Length",
            ));
        }
        body.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(chunk.len());
    }
    if let Some(expected) = content_length
        && (body.len() as u64) != expected
    {
        return Err(FetchError::MalformedResponse(
            "truncated HTTP/2 body before Content-Length",
        ));
    }
    Ok(body)
}

pub(super) async fn execute_h2_exchange(
    stream: RustlsAsyncStream<ClientConnection, ConnectedStream>,
    ctx: &HttpExchangeCtx<'_>,
) -> Result<Http1Response, FetchError> {
    let mut h2_builder = h2::client::Builder::new();
    apply_client_receive_windows(&mut h2_builder);
    if let Some(limit) =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&stream)
        && let Some(cap) = limit.checked_sub(9).and_then(|v| u32::try_from(v).ok())
        && cap >= 256
    {
        h2_builder.max_send_frame_size(cap);
    }
    let (sender, conn) = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(ctx.deadline.into()) => return Err(FetchError::TimedOut),
        res = h2_builder.handshake::<_, bytes::Bytes>(stream) => {
            res.map_err(|e| FetchError::dial_message(format!("HTTP/2 handshake failed: {e}")))?
        }
    };
    let _driver = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let mut ready_sender = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(ctx.deadline.into()) => return Err(FetchError::TimedOut),
        res = sender.ready() => {
            res.map_err(|e| FetchError::dial_message(format!("HTTP/2 sender not ready: {e}")))?
        }
    };

    let req = build_h2_request(ctx)?;
    let (resp_fut, _send_stream) = ready_sender
        .send_request(req, true)
        .map_err(|e| FetchError::dial_message(format!("HTTP/2 request send failed: {e}")))?;

    let resp = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(ctx.deadline.into()) => return Err(FetchError::TimedOut),
        res = resp_fut => {
            res.map_err(|e| FetchError::MalformedResponse(if e.is_io() {
                "HTTP/2 transport I/O error reading response"
            } else {
                "HTTP/2 protocol error reading response"
            }))?
        }
    };

    let status = resp.status().as_u16();
    let headers = resp.headers();
    let location = headers
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let etag = headers
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let last_modified = headers
        .get(http::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let content_length = parse_h2_content_length(headers)?;

    if status != 200 {
        return Ok(Http1Response {
            status,
            location,
            etag,
            last_modified,
            body: Vec::new(),
        });
    }

    let body = read_h2_body(
        resp.into_body(),
        content_length,
        ctx.max_body_bytes,
        ctx.deadline,
        ctx.cancel,
    )
    .await?;

    Ok(Http1Response {
        status,
        location,
        etag,
        last_modified,
        body,
    })
}

struct ParsedHttp1Headers {
    pub(super) status: u16,
    pub(super) location: Option<String>,
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

fn build_http1_request(ctx: &HttpExchangeCtx<'_>) -> Vec<u8> {
    let mut req = Vec::with_capacity(512);
    req.extend_from_slice(b"GET ");
    req.extend_from_slice(ctx.url.path_and_query.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(ctx.url.host_header.as_bytes());
    req.extend_from_slice(b"\r\nConnection: close\r\nAccept-Encoding: identity\r\n");

    let mut has_ua = false;
    if ctx.is_initial_origin {
        for (name, values) in ctx.group.headers.iter() {
            if name == "user-agent" {
                has_ua = true;
            }
            for val in values {
                req.extend_from_slice(name.as_bytes());
                req.extend_from_slice(b": ");
                req.extend_from_slice(val.as_bytes());
                req.extend_from_slice(b"\r\n");
            }
        }
    }
    if !has_ua {
        req.extend_from_slice(b"User-Agent: ");
        req.extend_from_slice(ctx.group.default_user_agent.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    if let Some(cond) = ctx.conditional {
        if let Some(etag) = cond.etag {
            req.extend_from_slice(b"If-None-Match: ");
            req.extend_from_slice(etag.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
        if let Some(lm) = cond.last_modified {
            req.extend_from_slice(b"If-Modified-Since: ");
            req.extend_from_slice(lm.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
    }
    req.extend_from_slice(b"\r\n");
    req
}

fn parse_http1_headers(head_bytes: &[u8], status: u16) -> Result<ParsedHttp1Headers, FetchError> {
    let head_text = std::str::from_utf8(head_bytes)
        .map_err(|_| FetchError::MalformedResponse("HTTP response headers not UTF-8"))?;
    let lines = head_text.split("\r\n").skip(1);

    let mut location = None;
    let mut etag = None;
    let mut last_modified = None;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let val = val.trim();
        match lower.as_str() {
            "location" if location.is_none() => location = Some(val.to_owned()),
            "etag" if etag.is_none() => etag = Some(val.to_owned()),
            "last-modified" if last_modified.is_none() => last_modified = Some(val.to_owned()),
            "content-length" => {
                let len = val
                    .parse::<u64>()
                    .map_err(|_| FetchError::MalformedResponse("invalid Content-Length"))?;
                if content_length.is_some_and(|prev| prev != len) {
                    return Err(FetchError::MalformedResponse(
                        "conflicting Content-Length headers",
                    ));
                }
                content_length = Some(len);
            }
            "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                chunked = true;
            }
            _ => {}
        }
    }
    Ok(ParsedHttp1Headers {
        status,
        location,
        etag,
        last_modified,
        content_length,
        chunked,
    })
}

fn parse_http1_head(
    heads: &mut weneed_transport_core::http1_response::ResponseHeads,
    buf: &mut Vec<u8>,
) -> Result<Option<(ParsedHttp1Headers, usize)>, FetchError> {
    use weneed_transport_core::http1_response::ResponseHeadError;

    let Some(head) = heads.scan(buf).map_err(|error| {
        FetchError::MalformedResponse(match error {
            ResponseHeadError::TooLarge => "HTTP response headers exceed 16 KiB",
            other => other.message(),
        })
    })? else {
        return Ok(None);
    };
    let fields = buf.get(..head.boundary)
        .ok_or(FetchError::MalformedResponse("invalid HTTP header boundary"))?;
    Ok(Some((parse_http1_headers(fields, head.status)?, head.boundary)))
}

pub(super) async fn execute_http1_exchange(
    mut stream: HttpCarrier,
    ctx: &HttpExchangeCtx<'_>,
) -> Result<Http1Response, FetchError> {
    let req = build_http1_request(ctx);
    write_all_deadline(&mut stream, &req, ctx.deadline, ctx.cancel).await?;
    flush_deadline(&mut stream, ctx.deadline, ctx.cancel).await?;

    let mut header_buf = Vec::with_capacity(2048);
    let mut heads = weneed_transport_core::http1_response::ResponseHeads::new(MAX_RESPONSE_HEADER_BYTES);
    let (parsed, header_end) = loop {
        if let Some(head) = parse_http1_head(&mut heads, &mut header_buf)? {
            break head;
        }
        let mut tmp = [0u8; 4096];
        let n = read_deadline(&mut stream, &mut tmp, ctx.deadline, ctx.cancel).await?;
        if n == 0 {
            return Err(FetchError::MalformedResponse(
                "unexpected EOF reading HTTP response headers",
            ));
        }
        let chunk = tmp
            .get(..n)
            .ok_or(FetchError::MalformedResponse("HTTP read exceeded buffer"))?;
        header_buf.extend_from_slice(chunk);
    };
    let leftover = header_buf
        .get(header_end.saturating_add(4)..)
        .ok_or(FetchError::MalformedResponse(
            "invalid HTTP header delimiter",
        ))?;

    if parsed.status != 200 {
        return Ok(Http1Response {
            status: parsed.status,
            location: parsed.location,
            etag: parsed.etag,
            last_modified: parsed.last_modified,
            body: Vec::new(),
        });
    }

    if let Some(len) = parsed.content_length
        && len > ctx.max_body_bytes
    {
        return Err(FetchError::ResponseTooLarge);
    }
    let body = if parsed.chunked {
        read_chunked_body(&mut stream, leftover, ctx.max_body_bytes, ctx.deadline, ctx.cancel)
            .await?
    } else if let Some(len) = parsed.content_length {
        read_exact_len_body(&mut stream, leftover, len, ctx.deadline, ctx.cancel).await?
    } else {
        read_eof_body(&mut stream, leftover, ctx.max_body_bytes, ctx.deadline, ctx.cancel).await?
    };

    Ok(Http1Response {
        status: parsed.status,
        location: parsed.location,
        etag: parsed.etag,
        last_modified: parsed.last_modified,
        body,
    })
}

async fn read_exact_len_body(
    stream: &mut HttpCarrier,
    leftover: &[u8],
    expected: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, FetchError> {
    let target = usize::try_from(expected).map_err(|_| FetchError::ResponseTooLarge)?;
    if leftover.len() > target {
        return Err(FetchError::MalformedResponse("excess bytes past Content-Length"));
    }
    let mut out = Vec::with_capacity(target.min(1024 * 1024));
    out.extend_from_slice(leftover);
    while out.len() < target {
        let mut buf = [0u8; 8192];
        let want = target.saturating_sub(out.len()).min(buf.len());
        let slice = buf
            .get_mut(..want)
            .ok_or(FetchError::MalformedResponse("invalid HTTP body read window"))?;
        let n = read_deadline(stream, slice, deadline, cancel).await?;
        if n == 0 {
            return Err(FetchError::MalformedResponse(
                "truncated HTTP body before Content-Length",
            ));
        }
        let chunk = buf
            .get(..n)
            .ok_or(FetchError::MalformedResponse("HTTP read exceeded buffer"))?;
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

async fn read_eof_body(
    stream: &mut HttpCarrier,
    leftover: &[u8],
    max_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, FetchError> {
    if leftover.len() as u64 > max_bytes {
        return Err(FetchError::ResponseTooLarge);
    }
    let mut out = leftover.to_vec();
    let mut buf = [0u8; 8192];
    loop {
        let n = read_deadline(stream, &mut buf, deadline, cancel).await?;
        if n == 0 {
            return Ok(out);
        }
        if (out.len() as u64).saturating_add(n as u64) > max_bytes {
            return Err(FetchError::ResponseTooLarge);
        }
        let chunk = buf
            .get(..n)
            .ok_or(FetchError::MalformedResponse("HTTP read exceeded buffer"))?;
        out.extend_from_slice(chunk);
    }
}

async fn read_chunked_body(
    stream: &mut HttpCarrier,
    leftover: &[u8],
    max_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, FetchError> {
    let mut raw = leftover.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            let tail = raw
                .get(pos..)
                .ok_or(FetchError::MalformedResponse("chunked cursor out of bounds"))?;
            if let Some(rel) = tail.windows(2).position(|w| w == b"\r\n") {
                break pos
                    .checked_add(rel)
                    .ok_or(FetchError::MalformedResponse("chunk offset overflow"))?;
            }
            if tail.len() > 1024 {
                return Err(FetchError::MalformedResponse("chunk size line too long"));
            }
            let mut tmp = [0u8; 4096];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err(FetchError::MalformedResponse("truncated chunked response"));
            }
            let chunk = tmp
                .get(..n)
                .ok_or(FetchError::MalformedResponse("HTTP read exceeded buffer"))?;
            raw.extend_from_slice(chunk);
        };
        let size_bytes = raw
            .get(pos..line_end)
            .ok_or(FetchError::MalformedResponse("invalid chunk size slice"))?;
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| FetchError::MalformedResponse("non-UTF8 chunk size"))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| FetchError::MalformedResponse("invalid chunk hex size"))?;
        pos = line_end
            .checked_add(2)
            .ok_or(FetchError::MalformedResponse("chunk header offset overflow"))?;
        if chunk_len == 0 {
            return Ok(out);
        }
        if (out.len() as u64).saturating_add(chunk_len as u64) > max_bytes {
            return Err(FetchError::ResponseTooLarge);
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or(FetchError::ResponseTooLarge)?;
        while raw.len().saturating_sub(pos) < needed {
            let mut tmp = [0u8; 8192];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err(FetchError::MalformedResponse("truncated chunk payload"));
            }
            let chunk = tmp
                .get(..n)
                .ok_or(FetchError::MalformedResponse("HTTP read exceeded buffer"))?;
            raw.extend_from_slice(chunk);
        }
        let payload_end = pos
            .checked_add(chunk_len)
            .ok_or(FetchError::ResponseTooLarge)?;
        let payload_slice = raw
            .get(pos..payload_end)
            .ok_or(FetchError::MalformedResponse(
                "chunk payload slice out of bounds",
            ))?;
        out.extend_from_slice(payload_slice);
        pos = payload_end;
        let crlf_end = pos
            .checked_add(2)
            .ok_or(FetchError::MalformedResponse("chunk terminator overflow"))?;
        if raw.get(pos..crlf_end) != Some(b"\r\n".as_slice()) {
            return Err(FetchError::MalformedResponse(
                "missing CRLF after chunk payload",
            ));
        }
        pos = crlf_end;
        if pos > 65536 {
            raw.drain(..pos);
            pos = 0;
        }
    }
}

async fn write_all_deadline(
    stream: &mut HttpCarrier,
    data: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), FetchError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(FetchError::TimedOut),
        res = stream.write_all(data) => res.map_err(|e| FetchError::dial_message(e.to_string())),
    }
}

async fn flush_deadline(
    stream: &mut HttpCarrier,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), FetchError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(FetchError::TimedOut),
        res = stream.flush() => res.map_err(|e| FetchError::dial_message(e.to_string())),
    }
}

async fn read_deadline(
    stream: &mut HttpCarrier,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<usize, FetchError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(FetchError::TimedOut),
        res = stream.read(buf) => res.map_err(|e| FetchError::dial_message(e.to_string())),
    }
}

pub(super) struct HttpsHopCtx<'a> {
    pub(super) current: &'a ParsedHttpUrl,
    pub(super) group: &'a NativeRemoteGroupPlan,
    pub(super) detour: Option<&'a PreparedDetour>,
    pub(super) dns: Option<&'a ConfiguredDnsResolver>,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) overall_deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) is_initial_origin: bool,
}

fn wrap_tls_carrier(
    ctx: &HttpsHopCtx<'_>,
    tls_stream: RustlsAsyncStream<ClientConnection, ConnectedStream>,
    path_dns_digest: [u8; 32],
) -> Result<(HttpCarrier, [u8; 32]), FetchError> {
    let negotiated_h2 = verify_negotiated_alpn(
        ctx.group.tls.as_ref(),
        ctx.is_initial_origin,
        tls_stream.negotiated_alpn(),
    )?;
    Ok((
        HttpCarrier::Tls {
            stream: Box::new(tls_stream),
            negotiated_h2,
        },
        path_dns_digest,
    ))
}

async fn connect_https_with_ech(
    ctx: &HttpsHopCtx<'_>,
    ech_plan: &weneed_config_adapter::ClientEchPlan,
    tls_cfg: &Arc<ClientConfig>,
    server_name: ServerName<'static>,
    require_tls13: bool,
) -> Result<(HttpCarrier, [u8; 32]), FetchError> {
    let outer_verifier = build_ech_outer_verifier(ctx.group.tls.as_ref())?;
    let ech_client = crate::ech_client::PreparedClientEch::prepare_remote(
        ech_plan,
        outer_verifier,
        ctx.group.tls.as_ref().is_some_and(|t| t.insecure),
    );
    let dns_backend = ctx
        .dns
        .map(|d| Arc::new(d.clone()) as Arc<dyn crate::live_reload::DnsEchLookupBackend>);
    let attempt1 = ech_client
        .resolve_async_with_backend(tls_cfg, ctx.overall_deadline, dns_backend)
        .await
        .map_err(|e| FetchError::Tls(format!("ECH resolution failed: {e}")))?;

    let (stream1, digest1) = dial_hop(
        ctx.current,
        ctx.group,
        ctx.detour,
        ctx.dns,
        ctx.platform,
        ctx.overall_deadline,
        ctx.cancel,
    )
    .await?;
    match drive_http1_tls_handshake(
        stream1,
        Arc::clone(&attempt1.config),
        server_name.clone(),
        require_tls13,
        ctx.overall_deadline,
        ctx.cancel,
    )
    .await
    {
        Ok(tls_stream) => wrap_tls_carrier(ctx, tls_stream, digest1),
        Err(first_err) => {
            if !ctx.cancel.is_cancelled()
                && Instant::now() < ctx.overall_deadline
                && let Some(retry_bytes) = attempt1.take_retry_configs()
                && let Ok(attempt2) =
                    ech_client.build_retry_attempt(tls_cfg, &retry_bytes, ctx.overall_deadline)
            {
                let (stream2, digest2) = dial_hop(
                    ctx.current,
                    ctx.group,
                    ctx.detour,
                    ctx.dns,
                    ctx.platform,
                    ctx.overall_deadline,
                    ctx.cancel,
                )
                .await?;
                let tls_stream2 = drive_http1_tls_handshake(
                    stream2,
                    attempt2.config,
                    server_name,
                    require_tls13,
                    ctx.overall_deadline,
                    ctx.cancel,
                )
                .await?;
                wrap_tls_carrier(ctx, tls_stream2, digest2)
            } else {
                Err(first_err)
            }
        }
    }
}

pub(super) async fn connect_https_initial_or_hop(
    ctx: &HttpsHopCtx<'_>,
) -> Result<(HttpCarrier, [u8; 32]), FetchError> {
    let tls_cfg = build_tls_client_config(ctx.group.tls.as_ref(), ctx.is_initial_origin)?;
    let require_tls13 = ctx.is_initial_origin
        && ctx
            .group
            .tls
            .as_ref()
            .is_some_and(|t| t.versions == TlsVersions::Tls13);
    let sni_host = if ctx.is_initial_origin {
        ctx.group
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref())
            .unwrap_or(&ctx.current.connect_host)
    } else {
        &ctx.current.connect_host
    };
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| FetchError::Tls("invalid SNI hostname".to_owned()))?;

    let ech_plan = ctx
        .is_initial_origin
        .then_some(ctx.group.tls.as_ref())
        .flatten()
        .and_then(|t| t.ech.as_ref());

    if let Some(ech_plan) = ech_plan {
        return connect_https_with_ech(ctx, ech_plan, &tls_cfg, server_name, require_tls13).await;
    }

    let (stream, path_dns_digest) = dial_hop(
        ctx.current,
        ctx.group,
        ctx.detour,
        ctx.dns,
        ctx.platform,
        ctx.overall_deadline,
        ctx.cancel,
    )
    .await?;
    let tls_stream = drive_http1_tls_handshake(
        stream,
        tls_cfg,
        server_name,
        require_tls13,
        ctx.overall_deadline,
        ctx.cancel,
    )
    .await?;
    let negotiated_h2 = verify_negotiated_alpn(
        ctx.group.tls.as_ref(),
        ctx.is_initial_origin,
        tls_stream.negotiated_alpn(),
    )?;
    Ok((
        HttpCarrier::Tls {
            stream: Box::new(tls_stream),
            negotiated_h2,
        },
        path_dns_digest,
    ))
}

fn verify_negotiated_alpn(
    plan: Option<&NativeRemoteTlsPlan>,
    is_initial_origin: bool,
    alpn: Option<&[u8]>,
) -> Result<bool, FetchError> {
    if let Some(proto) = alpn
        && proto != b"h2"
        && proto != b"http/1.1"
    {
        return Err(FetchError::Tls(
            "remote server negotiated unsupported ALPN protocol".to_owned(),
        ));
    }
    if is_initial_origin
        && let Some(configured) = plan.and_then(|p| p.alpn.as_ref()).filter(|a| !a.is_empty())
    {
        let allows_h2 = configured.iter().any(|item| item.as_ref() == "h2");
        let allows_h1 = configured.iter().any(|item| item.as_ref() == "http/1.1");
        match alpn {
            Some(b"h2") if !allows_h2 => {
                return Err(FetchError::Tls(
                    "remote server negotiated 'h2' ALPN which is disallowed by tls.alpn".to_owned(),
                ));
            }
            Some(b"http/1.1") if !allows_h1 => {
                return Err(FetchError::Tls(
                    "remote server negotiated 'http/1.1' ALPN which is disallowed by tls.alpn"
                        .to_owned(),
                ));
            }
            None if !allows_h1 => {
                return Err(FetchError::Tls(
                    "remote server omitted ALPN while tls.alpn requires 'h2'".to_owned(),
                ));
            }
            _ => {}
        }
    }
    Ok(alpn == Some(b"h2"))
}

async fn drive_http1_tls_handshake(
    stream: ConnectedStream,
    tls_cfg: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    require_tls13: bool,
    overall_deadline: Instant,
    cancel: &CancellationToken,
) -> Result<RustlsAsyncStream<ClientConnection, ConnectedStream>, FetchError> {
    let conn = ClientConnection::new(Arc::clone(&tls_cfg), server_name)
        .map_err(|e| FetchError::Tls(format!("TLS connection init failed: {e}")))?;
    let mut tls_stream =
        RustlsAsyncStream::new(stream, conn).with_client_config_ktls(&tls_cfg);
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(FetchError::Cancelled),
        () = tokio::time::sleep_until(overall_deadline.into()) => return Err(FetchError::TimedOut),
        res = tls_stream.complete_client_handshake() => {
            res.map_err(|e| FetchError::Tls(format!("TLS handshake failed: {e}")))?;
        }
    }
    if require_tls13
        && tls_stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
    {
        return Err(FetchError::Tls(
            "remote server negotiated TLS version below required TLS 1.3".to_owned(),
        ));
    }
    Ok(tls_stream)
}

pub(crate) use weneed_protocols::tls_bridge::RemoteTlsClientOptions;

fn build_ech_outer_verifier(
    plan: Option<&NativeRemoteTlsPlan>,
) -> Result<Arc<dyn ServerCertVerifier>, FetchError> {
    build_remote_ech_outer_verifier(plan)
}

pub(crate) fn build_remote_ech_outer_verifier(
    plan: Option<&NativeRemoteTlsPlan>,
) -> Result<Arc<dyn ServerCertVerifier>, FetchError> {
    weneed_protocols::tls_bridge::build_remote_ech_outer_verifier(plan).map_err(FetchError::Tls)
}

pub(crate) fn build_remote_tls_client_config(
    plan: Option<&NativeRemoteTlsPlan>,
    options: &RemoteTlsClientOptions,
) -> Result<Arc<ClientConfig>, FetchError> {
    weneed_protocols::tls_bridge::build_remote_tls_client_config(plan, options)
        .map_err(FetchError::Tls)
}

fn build_tls_client_config(
    plan: Option<&NativeRemoteTlsPlan>,
    is_initial_origin: bool,
) -> Result<Arc<ClientConfig>, FetchError> {
    let effective_alpn = is_initial_origin
        .then_some(plan)
        .flatten()
        .and_then(|p| p.alpn.as_ref())
        .filter(|alpn| !alpn.is_empty());
    if let Some(alpn) = effective_alpn
        && !alpn
            .iter()
            .any(|item| matches!(item.as_ref(), "h2" | "http/1.1"))
    {
        return Err(FetchError::Tls(
            "remote rule-set HTTPS fetcher requires 'h2' or 'http/1.1' in tls.alpn when set"
                .to_owned(),
        ));
    }

    let redirect_plan;
    let effective_plan = if is_initial_origin {
        plan
    } else {
        match plan {
            Some(p) if p.alpn.is_some() => {
                let mut cloned = p.clone();
                cloned.alpn = None;
                redirect_plan = cloned;
                Some(&redirect_plan)
            }
            other => other,
        }
    };
    let offers_h2 =
        effective_alpn.is_none_or(|alpn| alpn.iter().any(|item| item.as_ref() == "h2"));

    build_remote_tls_client_config(
        effective_plan,
        &RemoteTlsClientOptions {
            is_initial_origin,
            force_tls13: false,
            default_alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            disable_sni: false,
            apply_http1_browser_profile: !offers_h2,
        },
    )
}

#[cfg(test)]
mod rule_set_h2_wire_window_tests {
    use tokio::sync::oneshot;

    use super::*;
    use crate::h2_client_receive_windows::test_support::{
        H2_FRAME_SETTINGS, H2_SETTING_ENABLE_PUSH, H2_SETTING_INITIAL_WINDOW_SIZE,
        H2_SETTING_MAX_CONCURRENT_STREAMS, RFC9113_DEFAULT_WINDOW_BYTES, WIRE_TEST_TIMEOUT,
        build_in_memory_h2_tls_fixture, serve_raw_h2_first_flight_inspector,
    };
    use crate::rule_set_fetcher::{FetchOutcome, fetch_group};

    const RULE_SET_BODY: &[u8] = b"198.51.100.0/24\n";

    #[tokio::test]
    async fn rule_set_fetcher_h2_first_flight_advertises_receive_windows_and_disables_push() {
        let (ca_pem, server_tls) = build_in_memory_h2_tls_fixture(
            "RuleSet-H2-Window-Test-CA",
            "127.0.0.1",
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener
            .local_addr()
            .expect("query listener address")
            .port();
        let (client_done_tx, client_done_rx) = oneshot::channel();
        let server_task = tokio::spawn(serve_raw_h2_first_flight_inspector(
            listener,
            server_tls,
            RULE_SET_BODY,
            client_done_rx,
        ));

        let url = format!("https://127.0.0.1:{port}/rules.txt");
        let config_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "ruleSets": [{
                "tag": "remote-ip-rules",
                "type": "remote",
                "settings": {
                    "url": url,
                    "format": "textIp",
                    "maxSizeBytes": 65_536,
                    "tls": {
                        "alpn": ["h2", "http/1.1"],
                        "trust": { "caCerts": [ca_pem] }
                    }
                }
            }],
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 1080 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": {
                "final": "direct",
                "rules": [{
                    "when": { "ruleSet": ["remote-ip-rules"] },
                    "action": { "type": "route", "outbound": "direct" }
                }]
            }
        });
        let plan = weneed_config_adapter::parse_native_config_json(
            &serde_json::to_string(&config_json).expect("serialize rule-set config"),
        )
        .expect("parse rule-set config");
        let group = plan
            .rule_sets()
            .expect("rule-set plan present")
            .remote_groups
            .first()
            .expect("remote rule-set group present")
            .clone();

        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let cancel = CancellationToken::new();

        let outcome = tokio::time::timeout(
            WIRE_TEST_TIMEOUT,
            fetch_group(&group, None, None, &platform, None, &cancel),
        )
        .await
        .expect("HTTP/2 rule-set fetch must finish within timeout")
        .expect("HTTP/2 rule-set fetch must succeed");

        let FetchOutcome::Fetched { payload, .. } = outcome else {
            panic!("expected FetchOutcome::Fetched from remote HTTP/2 rule-set exchange");
        };
        assert_eq!(payload, RULE_SET_BODY);

        client_done_tx
            .send(())
            .expect("signal raw HTTP/2 peer after fetch completion");

        let capture = tokio::time::timeout(WIRE_TEST_TIMEOUT, server_task)
            .await
            .expect("raw HTTP/2 peer must finish within timeout")
            .expect("join raw HTTP/2 peer task");

        assert_eq!(
            capture.first_frame_kind, H2_FRAME_SETTINGS,
            "client connection preface must immediately start with SETTINGS"
        );
        assert_eq!(capture.request_stream_id, 1);
        assert_eq!(
            capture
                .settings
                .get(&H2_SETTING_INITIAL_WINDOW_SIZE)
                .copied(),
            Some(2_097_152),
            "Rule-set HTTP/2 fetcher must advertise 2 MiB SETTINGS_INITIAL_WINDOW_SIZE"
        );
        assert_eq!(
            capture.settings.get(&H2_SETTING_ENABLE_PUSH).copied(),
            Some(0),
            "Rule-set HTTP/2 fetcher must advertise SETTINGS_ENABLE_PUSH = 0"
        );
        assert_eq!(
            capture
                .settings
                .get(&H2_SETTING_MAX_CONCURRENT_STREAMS)
                .copied(),
            Some(0),
            "Rule-set HTTP/2 fetcher must advertise SETTINGS_MAX_CONCURRENT_STREAMS = 0"
        );
        assert_eq!(
            capture.connection_window_increment,
            4_194_304 - RFC9113_DEFAULT_WINDOW_BYTES,
            "Rule-set HTTP/2 fetcher must send Stream 0 WINDOW_UPDATE increment 4_128_769 (4 MiB - 65,535)"
        );
        assert_eq!(capture.connection_window_increment, 4_128_769);
    }
}

#[cfg(test)]
mod rule_set_http1_response_tests {
    use super::*;

    use weneed_transport_core::http1_response::ResponseHeads;

    fn expect_final(buf: &mut Vec<u8>) -> (ParsedHttp1Headers, usize) {
        parse_http1_head(&mut ResponseHeads::new(MAX_RESPONSE_HEADER_BYTES), buf)
            .expect("valid response sequence")
            .expect("expected final HTTP response")
    }

    #[test]
    fn informational_headers_preserve_final_response() {
        let interim: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n\
                               HTTP/1.1 102 Processing\r\n\r\n\
                               HTTP/1.1 103 Early Hints\r\nX-Test: \x80\xff\r\n\r\n\
                               HTTP/1.1 103 \xff\r\nETag: \"hint\"\r\n\r\n";
        let prefix: &[u8] = b"HTTP/1.1 200 OK\r\nETag: \"final\"\r\n";
        let body: &[u8] = b"198.51.100.0/24\n";
        let chunked_body: &[u8] = b"10\r\n198.51.100.0/24\n\r\n0\r\n\r\n";
        let cases = [
            (b"Content-Length: 16".as_slice(), Some(16_u64), false, body),
            (b"Transfer-Encoding: chunked".as_slice(), None, true, chunked_body),
            (b"Connection: close".as_slice(), None, false, body),
        ];
        for (framing, length, chunked, body) in cases {
            let mut buf = [interim, prefix, framing, b"\r\n\r\n", body].concat();
            let (parsed, end) = expect_final(&mut buf);
            assert_eq!((parsed.status, parsed.etag.as_deref()), (200, Some("\"final\"")));
            assert_eq!((parsed.content_length, parsed.chunked), (length, chunked));
            assert_eq!(buf.get(end + 4..), Some(body));
        }
    }

    #[test]
    fn informational_headers_preserve_split_response() {
        let mut buf = b"HTTP/1.1 103 Early Hints\r\nX-Test: ".to_vec();
        buf.resize(MAX_RESPONSE_HEADER_BYTES, b'a');
        buf.extend_from_slice(b"\r\n\r");
        let mut heads = ResponseHeads::new(MAX_RESPONSE_HEADER_BYTES);
        assert!(parse_http1_head(&mut heads, &mut buf).expect("partial interim").is_none());
        buf.extend_from_slice(b"\nHTTP/1.1 200");
        assert!(parse_http1_head(&mut heads, &mut buf).expect("partial final").is_none());
        assert_eq!(buf, b"HTTP/1.1 200");
        buf.extend_from_slice(b" OK\r\nContent-Length: 0\r\n\r\n");
        let (parsed, _) = parse_http1_head(&mut heads, &mut buf)
            .expect("valid final head")
            .expect("complete final head");
        assert_eq!(parsed.status, 200);
    }

    #[tokio::test]
    async fn informational_exchange_reads_only_the_final_rule_set() {
        use crate::rule_set_fetcher::CancelOnDrop;
        use std::time::Duration;

        let url = "http://127.0.0.1/rules";
        let config = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [{
                "tag": "remote-rules", "type": "remote",
                "settings": {"url": url, "format": "textIp"}
            }],
            "inbound": [{
                "tag": "local", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["remote-rules"]},
                           "action": {"type": "route", "outbound": "direct"}}]
            }
        });
        let plan = weneed_config_adapter::parse_native_config_json(&config.to_string())
            .expect("test rule-set plan");
        let group = plan.rule_sets().expect("rule sets").remote_groups.first().expect("group");
        let expected = b"198.51.100.0/24\n";
        for body in [
            b"Content-Length: 16\r\n\r\n198.51.100.0/24\n".as_slice(),
            b"Transfer-Encoding: chunked\r\n\r\n10\r\n198.51.100.0/24\n\r\n0\r\n\r\n",
            b"Connection: close\r\n\r\n198.51.100.0/24\n",
        ] {
            let ctx = HttpExchangeCtx {
                url: &ParsedHttpUrl::parse(url).expect("loopback URL"),
                group,
                is_initial_origin: true,
                conditional: None,
                max_body_bytes: expected.len() as u64,
                deadline: Instant::now() + Duration::from_secs(30),
                cancel: &CancellationToken::new(),
            };
            let (stream, mut peer) = tokio::io::duplex(512);
            let carrier = HttpCarrier::Plain(ConnectedStream::DetourDuplex {
                stream,
                _bridge_cancel: CancelOnDrop(CancellationToken::new()),
            });
            let head = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\
                         ETag: \"old\"\r\n\r\nHTTP/1.1 200 OK\r\nETag: \"new\"\r\n";
            let wire = [head.as_slice(), body].concat();
            peer.write_all(&wire).await.expect("queue response");
            peer.shutdown().await.expect("finish response");
            let result = execute_http1_exchange(carrier, &ctx).await.expect("fetch rule set");
            assert_eq!(result.status, 200);
            assert_eq!(result.etag.as_deref(), Some("\"new\""));
            assert_eq!(result.body, expected);
        }
    }

    #[test]
    fn informational_headers_preserve_terminal_status_and_validation() {
        let mut buf =
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n".to_vec();
        assert_eq!(expect_final(&mut buf).0.status, 304);
        let mut buf = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                        Upgrade: websocket\r\n\r\n"
            .to_vec();
        assert_eq!(expect_final(&mut buf).0.status, 101);

        let invalid = b"HTTP/1.1 200 OK\r\nX-Test: \xff\r\n\r\n".to_vec();
        let oversized = vec![b'a'; MAX_RESPONSE_HEADER_BYTES + 4];
        let bad_status = b"HTTP/1.1 0103 Early Hints\r\n\r\n".to_vec();
        for (mut buf, expected) in [
            (invalid, "HTTP response headers not UTF-8"),
            (oversized, "HTTP response headers exceed 16 KiB"),
            (bad_status, "invalid HTTP status code"),
        ] {
            assert!(matches!(
                parse_http1_head(&mut ResponseHeads::new(MAX_RESPONSE_HEADER_BYTES), &mut buf),
                Err(FetchError::MalformedResponse(message)) if message == expected
            ));
        }
    }
}
