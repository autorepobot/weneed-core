// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io::{self, Read as _, Write as _};
use std::time::Instant;

use rustls::ClientConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::{NativeHealthCheckMethod, NativeHealthCheckPlan};
use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::socks_raw_async_session::RawUploadReady;

use super::MAX_UNIFIED_DELAY_DRAIN_BYTES;
use super::health_check::ParsedProbeUrl;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) enum ProbeTransport {
    Vless(Box<crate::socks_raw_async_session::VlessRawUploadReady>),
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUploadReady>),
    #[cfg(feature = "transport-anytls")]
    AnyTls(Box<crate::anytls_stream::AnyTlsUploadReady>),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Box<crate::hysteria2::Hysteria2UploadReady>),
    #[cfg(feature = "transport-tuic")]
    Tuic(Box<crate::tuic::TuicUploadReady>),
    External(
        weneed_protocols::hooks::BoxedNativeRead,
        weneed_protocols::hooks::BoxedNativeWrite,
    ),
    Reverse(Box<crate::vless_reverse::ReverseUploadReady>),
    DetourStream(Box<crate::socks_raw_async_session::DetourStreamReady>),
}

#[cfg(feature = "experimental-vless-raw-async")]
impl ProbeTransport {
    pub(super) fn from_raw_ready(ready: RawUploadReady) -> io::Result<Self> {
        match ready {
            RawUploadReady::Vless(v) => Ok(Self::Vless(Box::new(v))),
            RawUploadReady::Shadowsocks(s) => Ok(Self::Shadowsocks(Box::new(s))),
            #[cfg(feature = "transport-anytls")]
            RawUploadReady::AnyTls(a) => Ok(Self::AnyTls(Box::new(a))),
            #[cfg(feature = "transport-hysteria2")]
            RawUploadReady::Hysteria2(h) => Ok(Self::Hysteria2(Box::new(h))),
            #[cfg(feature = "transport-tuic")]
            RawUploadReady::Tuic(t) => Ok(Self::Tuic(Box::new(t))),
            RawUploadReady::External(ext) => {
                let (r, w) = ext.into_split_boxed();
                Ok(Self::External(r, w))
            }
            RawUploadReady::Reverse(r) => Ok(Self::Reverse(Box::new(r))),
            RawUploadReady::DetourStream(d) => Ok(Self::DetourStream(Box::new(d))),
            RawUploadReady::GroupCancelled { inner, .. }
            | RawUploadReady::WithOutbound { inner, .. }
            | RawUploadReady::PolicyGuarded { inner, .. } => Self::from_raw_ready(*inner),
        }
    }

    pub(super) async fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vless(v) => v.reader.read(buf).await,
            Self::Shadowsocks(s) => s.reader.read(buf).await,
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(a) => a.reader.read(buf).await,
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(h) => h.reader.read(buf).await,
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(t) => t.reader.read(buf).await,
            Self::External(r, _) => r.read(buf).await,
            Self::Reverse(r) => r.reader.read(buf).await,
            Self::DetourStream(d) => d.reader.read(buf).await,
        }
    }

    pub(super) async fn write_all_bytes(&mut self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = match self {
                Self::Vless(v) => v.writer.write(buf).await?,
                Self::Shadowsocks(s) => s.writer.write(buf).await?,
                #[cfg(feature = "transport-anytls")]
                Self::AnyTls(a) => a.writer.write(buf).await?,
                #[cfg(feature = "transport-hysteria2")]
                Self::Hysteria2(h) => h.writer.write(buf).await?,
                #[cfg(feature = "transport-tuic")]
                Self::Tuic(t) => t.writer.write(buf).await?,
                Self::External(_, w) => w.write(buf).await?,
                Self::Reverse(r) => r.writer.write(buf).await?,
                Self::DetourStream(d) => d.writer.write(buf).await?,
            };
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "proxy write zero"));
            }
            let Some(rest) = buf.get(n..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy write exceeded buffer length",
                ));
            };
            buf = rest;
        }
        Ok(())
    }
}

pub(super) enum ProbeStream {
    Direct(TcpStream),
    DirectTls {
        io: TcpStream,
        tls: Box<ClientConnection>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Carrier(ProbeTransport),
    #[cfg(feature = "experimental-vless-raw-async")]
    CarrierTls {
        io: ProbeTransport,
        tls: Box<ClientConnection>,
    },
}

impl ProbeStream {
    pub(super) async fn write_all_deadline(
        &mut self,
        data: &[u8],
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        match self {
            Self::Direct(tcp) => with_deadline(tcp.write_all(data), deadline, cancel).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Carrier(c) => with_deadline(c.write_all_bytes(data), deadline, cancel).await,
            Self::DirectTls { io, tls } => {
                tls.writer().write_all(data)?;
                tls.writer().flush()?;
                flush_tls_tcp(io, tls, deadline, cancel).await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::CarrierTls { io, tls } => {
                tls.writer().write_all(data)?;
                tls.writer().flush()?;
                flush_tls_carrier(io, tls, deadline, cancel).await
            }
        }
    }

    pub(super) async fn read_deadline(
        &mut self,
        out: &mut [u8],
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<usize> {
        match self {
            Self::Direct(tcp) => with_deadline(tcp.read(out), deadline, cancel).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Carrier(c) => with_deadline(c.read_bytes(out), deadline, cancel).await,
            Self::DirectTls { io, tls } => read_tls_tcp(io, tls, out, deadline, cancel).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::CarrierTls { io, tls } => {
                read_tls_carrier(io, tls, out, deadline, cancel).await
            }
        }
    }

    pub(super) async fn complete_tls_handshake(
        &mut self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        match self {
            Self::DirectTls { io, tls } => {
                while tls.is_handshaking() {
                    flush_tls_tcp(io, tls, deadline, cancel).await?;
                    if tls.wants_read() {
                        let mut buf = [0u8; 8192];
                        let n = with_deadline(io.read(&mut buf), deadline, cancel).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TLS handshake EOF",
                            ));
                        }
                        let Some(mut rd) = buf.get(..n) else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "TLS handshake read exceeded buffer length",
                            ));
                        };
                        tls.read_tls(&mut rd)?;
                        tls.process_new_packets().map_err(io::Error::other)?;
                    }
                }
                flush_tls_tcp(io, tls, deadline, cancel).await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::CarrierTls { io, tls } => {
                while tls.is_handshaking() {
                    flush_tls_carrier(io, tls, deadline, cancel).await?;
                    if tls.wants_read() {
                        let mut buf = [0u8; 8192];
                        let n = with_deadline(io.read_bytes(&mut buf), deadline, cancel).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TLS handshake EOF",
                            ));
                        }
                        let Some(mut rd) = buf.get(..n) else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "TLS handshake read exceeded buffer length",
                            ));
                        };
                        tls.read_tls(&mut rd)?;
                        tls.process_new_packets().map_err(io::Error::other)?;
                    }
                }
                flush_tls_carrier(io, tls, deadline, cancel).await
            }
            _ => Ok(()),
        }
    }
}

pub(super) async fn with_deadline<F, T>(
    fut: F,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        () = tokio::time::sleep_until(deadline.into()) => Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
        res = fut => res,
    }
}

pub(super) async fn flush_tls_tcp(
    io: &mut TcpStream,
    tls: &mut ClientConnection,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<()> {
    while tls.wants_write() {
        let mut buf = Vec::new();
        tls.write_tls(&mut buf)?;
        if !buf.is_empty() {
            with_deadline(io.write_all(&buf), deadline, cancel).await?;
        }
    }
    Ok(())
}

pub(super) async fn read_tls_tcp(
    io: &mut TcpStream,
    tls: &mut ClientConnection,
    out: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<usize> {
    loop {
        match tls.reader().read(out) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                flush_tls_tcp(io, tls, deadline, cancel).await?;
                let mut wire = [0u8; 8192];
                let n = with_deadline(io.read(&mut wire), deadline, cancel).await?;
                if n == 0 {
                    return Ok(0);
                }
                let Some(mut rd) = wire.get(..n) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS read exceeded buffer length",
                    ));
                };
                tls.read_tls(&mut rd)?;
                tls.process_new_packets().map_err(io::Error::other)?;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) async fn flush_tls_carrier(
    io: &mut ProbeTransport,
    tls: &mut ClientConnection,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<()> {
    while tls.wants_write() {
        let mut buf = Vec::new();
        tls.write_tls(&mut buf)?;
        if !buf.is_empty() {
            with_deadline(io.write_all_bytes(&buf), deadline, cancel).await?;
        }
    }
    Ok(())
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) async fn read_tls_carrier(
    io: &mut ProbeTransport,
    tls: &mut ClientConnection,
    out: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<usize> {
    loop {
        match tls.reader().read(out) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                flush_tls_carrier(io, tls, deadline, cancel).await?;
                let mut wire = [0u8; 8192];
                let n = with_deadline(io.read_bytes(&mut wire), deadline, cancel).await?;
                if n == 0 {
                    return Ok(0);
                }
                let Some(mut rd) = wire.get(..n) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS read exceeded buffer length",
                    ));
                };
                tls.read_tls(&mut rd)?;
                tls.process_new_packets().map_err(io::Error::other)?;
            }
            Err(err) => return Err(err),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "HTTP/1.1 health probe handles interim 1xx headers, unifiedDelay keep-alive 2nd RTT, and cancellation propagation"
)]
pub(super) async fn run_http_probe(
    mut stream: ProbeStream,
    url: &ParsedProbeUrl,
    hc: &NativeHealthCheckPlan,
    user_agent: &str,
    started: Instant,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<u64> {
    let method = hc.method.as_str();
    let head_only = hc.method == NativeHealthCheckMethod::Head;
    if !hc.unified_delay {
        let req = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n",
            url.path_and_query, url.host_header
        );
        stream
            .write_all_deadline(req.as_bytes(), deadline, cancel)
            .await?;
        let mut leftover = Vec::new();
        let (status, _, _, _) = read_http_head(&mut stream, &mut leftover, deadline, cancel).await?;
        if !hc.status_matches(status) {
            return Err(io::Error::other("unexpected health check status"));
        }
        return Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    }

    // L07-05 unifiedDelay: single timeoutSecs total budget, 2 sequential HTTP/1.1 requests.
    let t1 = Instant::now();
    let req1 = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nConnection: keep-alive\r\n\r\n",
        url.path_and_query, url.host_header
    );
    stream
        .write_all_deadline(req1.as_bytes(), deadline, cancel)
        .await?;
    let mut leftover = Vec::new();
    let (status1, cl1, chunked1, conn_close1) =
        read_http_head(&mut stream, &mut leftover, deadline, cancel).await?;
    if !hc.status_matches(status1) {
        return Err(io::Error::other("first unifiedDelay response status failed"));
    }
    let body_drained = if !head_only && !matches!(status1, 100..=199 | 204 | 304) {
        drain_http_body(
            &mut stream,
            &mut leftover,
            cl1,
            chunked1,
            conn_close1,
            deadline,
            cancel,
        )
        .await
    } else {
        Ok(!conn_close1)
    };
    let rtt1_ms = u64::try_from(t1.elapsed().as_millis()).unwrap_or(u64::MAX);
    if cancel.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "health check cancelled",
        ));
    }
    match body_drained {
        Err(err) if err.kind() == io::ErrorKind::Interrupted => return Err(err),
        Ok(true) if !conn_close1 => {}
        Err(err) => {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "outbound_group.health_check",
                &format!(
                    "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: 1st-response body drain failed ({})",
                    url.host_header,
                    err.kind(),
                ),
            );
            return Ok(rtt1_ms);
        }
        Ok(false | true) => {
            // Peer closed keep-alive after 1st response; fall back to paired (status1, rtt1).
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "outbound_group.health_check",
                &format!(
                    "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: peer closed keep-alive after 1st response",
                    url.host_header,
                ),
            );
            return Ok(rtt1_ms);
        }
    }

    let t2 = Instant::now();
    let req2 = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n",
        url.path_and_query, url.host_header
    );
    if let Err(err) = stream
        .write_all_deadline(req2.as_bytes(), deadline, cancel)
        .await
    {
        if err.kind() == io::ErrorKind::Interrupted || cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "health check cancelled during unifiedDelay 2nd request",
            ));
        }
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "outbound_group.health_check",
            &format!(
                "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: 2nd request write failed ({})",
                url.host_header,
                err.kind(),
            ),
        );
        return Ok(rtt1_ms);
    }
    match read_http_head(&mut stream, &mut leftover, deadline, cancel).await {
        Ok((status2, _, _, _)) => {
            if hc.status_matches(status2) {
                Ok(u64::try_from(t2.elapsed().as_millis()).unwrap_or(u64::MAX))
            } else {
                Err(io::Error::other("second unifiedDelay response status failed"))
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::Interrupted || cancel.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "health check cancelled during unifiedDelay 2nd response",
                ));
            }
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "outbound_group.health_check",
                &format!(
                    "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: 2nd response read failed ({})",
                    url.host_header,
                    err.kind(),
                ),
            );
            Ok(rtt1_ms)
        }
    }
}

pub(super) async fn read_http_head(
    stream: &mut ProbeStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(u16, Option<u64>, bool, bool)> {
    const MAX_INTERIM_RESPONSES: usize = 16;
    let mut interim_count = 0usize;
    loop {
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response header too large",
                ));
            }
            let mut chunk = [0u8; 2048];
            let n = stream.read_deadline(&mut chunk, deadline, cancel).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before response headers",
                ));
            }
            let Some(slice) = chunk.get(..n) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "probe read exceeded buffer length",
                ));
            };
            buf.extend_from_slice(slice);
        };
        let head_bytes = header_end
            .checked_sub(4)
            .and_then(|end| buf.get(..end))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed response headers")
            })?;
        let head = std::str::from_utf8(head_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 headers"))?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.split_whitespace();
        let ver = parts.next().unwrap_or("");
        if !ver.starts_with("HTTP/1.") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not HTTP/1.x",
            ));
        }
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad status"))?;
        if (100..=199).contains(&status) {
            // Spec L1635: skip interim 1xx headers and evaluate the first non-1xx final response.
            buf.drain(..header_end);
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many interim 1xx HTTP responses",
                ));
            }
            continue;
        }
        let mut content_length = None;
        let mut chunked = false;
        let mut conn_close = ver == "HTTP/1.0";
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<u64>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("connection") {
                let low = value.trim().to_ascii_lowercase();
                if low.contains("close") {
                    conn_close = true;
                } else if low.contains("keep-alive") {
                    conn_close = false;
                }
            }
        }
        buf.drain(..header_end);
        return Ok((status, content_length, chunked, conn_close));
    }
}

async fn drain_chunked_http_body(
    stream: &mut ProbeStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<bool> {
    let mut drained_total: usize = 0;
    loop {
        let pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > MAX_UNIFIED_DELAY_DRAIN_BYTES {
                return Ok(false);
            }
            let mut tmp = [0u8; 2048];
            let n = stream.read_deadline(&mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Ok(false);
            }
            let Some(slice) = tmp.get(..n) else {
                return Ok(false);
            };
            buf.extend_from_slice(slice);
        };
        let Some(size_bytes) = buf.get(..pos) else {
            return Ok(false);
        };
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk hex"))?;
        buf.drain(..pos.saturating_add(2).min(buf.len()));
        if chunk_len == 0 {
            while buf.len() < 2 {
                let mut tmp = [0u8; 64];
                let n = stream.read_deadline(&mut tmp, deadline, cancel).await?;
                if n == 0 {
                    return Ok(false);
                }
                let Some(slice) = tmp.get(..n) else {
                    return Ok(false);
                };
                buf.extend_from_slice(slice);
            }
            buf.drain(..2);
            return Ok(true);
        }
        if drained_total.saturating_add(chunk_len) > MAX_UNIFIED_DELAY_DRAIN_BYTES {
            return Ok(false);
        }
        drained_total += chunk_len;
        let Some(need) = chunk_len.checked_add(2) else {
            return Ok(false);
        };
        while buf.len() < need {
            if buf.len() > MAX_UNIFIED_DELAY_DRAIN_BYTES + 4096 {
                return Ok(false);
            }
            let mut tmp = [0u8; 4096];
            let n = stream.read_deadline(&mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Ok(false);
            }
            let Some(slice) = tmp.get(..n) else {
                return Ok(false);
            };
            buf.extend_from_slice(slice);
        }
        buf.drain(..need);
    }
}

pub(super) async fn drain_http_body(
    stream: &mut ProbeStream,
    buf: &mut Vec<u8>,
    content_length: Option<u64>,
    chunked: bool,
    conn_close: bool,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<bool> {
    if chunked {
        return drain_chunked_http_body(stream, buf, deadline, cancel).await;
    }
    if let Some(len) = content_length {
        if len > u64::try_from(MAX_UNIFIED_DELAY_DRAIN_BYTES).unwrap_or(u64::MAX) {
            return Ok(false);
        }
        let mut remaining = usize::try_from(len).unwrap_or(usize::MAX);
        let take = remaining.min(buf.len());
        buf.drain(..take);
        remaining -= take;
        while remaining > 0 {
            let mut tmp = [0u8; 4096];
            let n = stream.read_deadline(&mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Ok(false);
            }
            let drop_n = remaining.min(n);
            remaining -= drop_n;
            if let Some(extra) = tmp.get(drop_n..n)
                && !extra.is_empty()
            {
                buf.extend_from_slice(extra);
            }
        }
        return Ok(true);
    }
    let _ = conn_close;
    Ok(false)
}
