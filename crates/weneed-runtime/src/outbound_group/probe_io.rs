// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io::{self, Read as _, Write as _};
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::{NativeHealthCheckMethod, NativeHealthCheckPlan};
use weneed_reality_server_flight::CancellationToken;

use crate::socks_raw_async_session::LeafStream;

use super::MAX_UNIFIED_DELAY_DRAIN_BYTES;
use super::health_check::ParsedProbeUrl;

const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const GRACEFUL_CLOSE_BUDGET: Duration = Duration::from_millis(500);
const GRACEFUL_RETIRE_RESERVE: Duration = Duration::from_millis(150);
const MAX_CLOSE_DRAIN_BYTES: usize = 16 * 1024;

pub(super) enum ProbeStream {
    Direct(TcpStream),
    DirectTls {
        io: TcpStream,
        tls: Box<ClientConnection>,
    },
    Carrier(LeafStream),
    CarrierTls {
        io: LeafStream,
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
            Self::Carrier(c) => with_deadline(c.write_all_bytes(data), deadline, cancel).await,
            Self::DirectTls { io, tls } => {
                tls.writer().write_all(data)?;
                tls.writer().flush()?;
                flush_tls_tcp(io, tls, deadline, cancel).await
            }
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
            Self::Carrier(c) => with_deadline(c.read_bytes(out), deadline, cancel).await,
            Self::DirectTls { io, tls } => read_tls_tcp(io, tls, out, deadline, cancel).await,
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

    pub(super) async fn close_gracefully(&mut self, deadline: Instant, cancel: &CancellationToken) {
        if cancel.is_cancelled() {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let close_deadline = deadline.min(now + GRACEFUL_CLOSE_BUDGET);
        let drain_deadline = close_deadline
            .checked_sub(GRACEFUL_RETIRE_RESERVE)
            .map_or(now, |d| d.max(now));
        match self {
            Self::Direct(tcp) => {
                let _ = with_deadline(tcp.shutdown(), close_deadline, cancel).await;
                drain_tcp_eof(tcp, close_deadline, cancel).await;
            }
            Self::DirectTls { io, tls } => {
                tls.send_close_notify();
                let _ = flush_tls_tcp(io, tls, close_deadline, cancel).await;
                let _ = with_deadline(io.shutdown(), close_deadline, cancel).await;
                drain_tcp_eof(io, close_deadline, cancel).await;
            }
            Self::Carrier(carrier) => {
                let _ = with_deadline(carrier.finish_write(), close_deadline, cancel).await;
                drain_carrier_eof(carrier, drain_deadline, cancel).await;
                let _ = with_deadline(carrier.close_session(), close_deadline, cancel).await;
            }
            Self::CarrierTls { io, tls } => {
                tls.send_close_notify();
                let _ = flush_tls_carrier(io, tls, close_deadline, cancel).await;
                let _ = with_deadline(io.finish_write(), close_deadline, cancel).await;
                drain_carrier_eof(io, drain_deadline, cancel).await;
                let _ = with_deadline(io.close_session(), close_deadline, cancel).await;
            }
        }
    }
}

async fn drain_tcp_eof(tcp: &mut TcpStream, deadline: Instant, cancel: &CancellationToken) {
    let mut buf = [0u8; 2048];
    let mut drained = 0usize;
    while drained < MAX_CLOSE_DRAIN_BYTES && Instant::now() < deadline && !cancel.is_cancelled() {
        match with_deadline(tcp.read(&mut buf), deadline, cancel).await {
            Ok(0) | Err(_) => break,
            Ok(n) => drained = drained.saturating_add(n),
        }
    }
}

async fn drain_carrier_eof(
    carrier: &mut LeafStream,
    deadline: Instant,
    cancel: &CancellationToken,
) {
    let mut buf = [0u8; 2048];
    let mut drained = 0usize;
    while drained < MAX_CLOSE_DRAIN_BYTES && Instant::now() < deadline && !cancel.is_cancelled() {
        match with_deadline(carrier.read_bytes(&mut buf), deadline, cancel).await {
            Ok(0) | Err(_) => break,
            Ok(n) => drained = drained.saturating_add(n),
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

pub(super) async fn flush_tls_carrier(
    io: &mut LeafStream,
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

pub(super) async fn read_tls_carrier(
    io: &mut LeafStream,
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

pub(super) async fn run_http_probe(
    mut stream: ProbeStream,
    url: &ParsedProbeUrl,
    hc: &NativeHealthCheckPlan,
    user_agent: &str,
    started: Instant,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<u64> {
    let (result, should_close_gracefully) = Box::pin(run_http_probe_exchange(
        &mut stream,
        url,
        hc,
        user_agent,
        started,
        deadline,
        cancel,
    ))
    .await;
    if should_close_gracefully {
        stream.close_gracefully(deadline, cancel).await;
    }
    result
}

#[allow(
    clippy::too_many_lines,
    reason = "HTTP/1.1 health probe handles interim 1xx headers, unifiedDelay keep-alive 2nd RTT, and cancellation propagation"
)]
async fn run_http_probe_exchange(
    stream: &mut ProbeStream,
    url: &ParsedProbeUrl,
    hc: &NativeHealthCheckPlan,
    user_agent: &str,
    started: Instant,
    deadline: Instant,
    cancel: &CancellationToken,
) -> (io::Result<u64>, bool) {
    let method = hc.method.as_str();
    let head_only = hc.method == NativeHealthCheckMethod::Head;
    if !hc.unified_delay {
        let req = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n",
            url.path_and_query, url.host_header
        );
        if let Err(err) = stream
            .write_all_deadline(req.as_bytes(), deadline, cancel)
            .await
        {
            return (Err(err), false);
        }
        let mut leftover = Vec::new();
        let (status, _, _, _) = match read_http_head(stream, &mut leftover, deadline, cancel).await
        {
            Ok(parsed) => parsed,
            Err(err) => return (Err(err), false),
        };
        if !hc.status_matches(status) {
            return (Err(io::Error::other("unexpected health check status")), true);
        }
        return (
            Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
            true,
        );
    }

    // unifiedDelay shares a single timeoutSecs budget across two sequential HTTP/1.1 requests.
    let t1 = Instant::now();
    let req1 = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nConnection: keep-alive\r\n\r\n",
        url.path_and_query, url.host_header
    );
    if let Err(err) = stream
        .write_all_deadline(req1.as_bytes(), deadline, cancel)
        .await
    {
        return (Err(err), false);
    }
    let mut leftover = Vec::new();
    let (status1, cl1, chunked1, conn_close1) =
        match read_http_head(stream, &mut leftover, deadline, cancel).await {
            Ok(parsed) => parsed,
            Err(err) => return (Err(err), false),
        };
    if !hc.status_matches(status1) {
        return (
            Err(io::Error::other("first unifiedDelay response status failed")),
            true,
        );
    }
    let body_drained = if !head_only && !matches!(status1, 100..=199 | 204 | 304) {
        drain_http_body(
            stream,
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
        return (
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "health check cancelled",
            )),
            false,
        );
    }
    match body_drained {
        Err(err) if err.kind() == io::ErrorKind::Interrupted => return (Err(err), false),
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
            return (Ok(rtt1_ms), true);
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
            return (Ok(rtt1_ms), true);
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
            return (
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "health check cancelled during unifiedDelay 2nd request",
                )),
                false,
            );
        }
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "outbound_group.health_check",
            &format!(
                "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: 2nd request write failed ({})",
                url.host_header,
                err.kind(),
            ),
        );
        return (Ok(rtt1_ms), true);
    }
    match read_http_head(stream, &mut leftover, deadline, cancel).await {
        Ok((status2, _, _, _)) => {
            if hc.status_matches(status2) {
                (
                    Ok(u64::try_from(t2.elapsed().as_millis()).unwrap_or(u64::MAX)),
                    true,
                )
            } else {
                (
                    Err(io::Error::other("second unifiedDelay response status failed")),
                    true,
                )
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::Interrupted || cancel.is_cancelled() {
                return (
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "health check cancelled during unifiedDelay 2nd response",
                    )),
                    false,
                );
            }
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "outbound_group.health_check",
                &format!(
                    "unifiedDelay falling back to 1st-request RTT ({rtt1_ms}ms) for {}: 2nd response read failed ({})",
                    url.host_header,
                    err.kind(),
                ),
            );
            (Ok(rtt1_ms), true)
        }
    }
}

pub(super) async fn read_http_head(
    stream: &mut ProbeStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(u16, Option<u64>, bool, bool)> {
    let mut heads = weneed_transport_core::http1_response::ResponseHeads::new(MAX_HTTP_HEADER_BYTES);
    let final_head = loop {
        if let Some(head) = heads
            .scan(buf)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        {
            break head;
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
    let status = final_head.status;
    if status == 101 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected protocol switch for HTTP probe",
        ));
    }
    let head_bytes = buf.get(..final_head.boundary)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed response headers"))?;
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 headers"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut content_length = None;
    let mut chunked = false;
    let mut conn_close = status_line.starts_with("HTTP/1.0");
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
    buf.drain(..final_head.boundary + 4);
    Ok((status, content_length, chunked, conn_close))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use weneed_protocols::socks_raw_async_session::{DetourStreamReady, RawUploadReady};

    use super::super::health_check::parse_probe_url;

    fn duplex_carrier(capacity: usize) -> (LeafStream, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(capacity);
        let ready =
            RawUploadReady::DetourStream(DetourStreamReady::new(client, CancellationToken::new()));
        (LeafStream::try_from(ready).expect("leaf stream"), server)
    }

    #[tokio::test]
    async fn informational_probe_accepts_opaque_hints_but_never_reads_beyond_a_switch() {
        let (connection, mut peer) = duplex_carrier(1024);
        let mut stream = ProbeStream::Carrier(connection);
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut buf = Vec::new();
        peer.write_all(
            b"HTTP/1.1 103 Early Hints\r\nX-Hint: \xff\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        )
        .await
        .expect("queue probe response");
        let head = read_http_head(&mut stream, &mut buf, deadline, &cancel)
            .await
            .expect("final probe response");
        assert_eq!(head, (200, Some(3), false, false));
        assert_eq!(buf, b"abc");
        buf.clear();
        peer.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
            .await
            .expect("queue terminal response");
        peer.shutdown().await.expect("finish probe response");
        let error = read_http_head(&mut stream, &mut buf, deadline, &cancel)
            .await
            .expect_err("probe did not negotiate an upgrade");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    async fn read_one_http_request(peer: &mut tokio::io::DuplexStream) {
        let mut req = Vec::new();
        let mut buf = [0u8; 512];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = peer.read(&mut buf).await.expect("read probe request");
            assert_ne!(n, 0, "unexpected EOF before HTTP request headers");
            req.extend_from_slice(&buf[..n]);
        }
    }

    #[tokio::test]
    async fn http_probe_gracefully_closes_carrier_and_drains_peer_eof() {
        for unified_delay in [false, true] {
            let (carrier, mut peer) = duplex_carrier(4096);
            let url = parse_probe_url("http://probe.test/generate_204").expect("probe url");
            let hc = NativeHealthCheckPlan {
                unified_delay,
                ..NativeHealthCheckPlan::default()
            };
            let cancel = CancellationToken::new();
            let started = Instant::now();
            let deadline = started + Duration::from_secs(15);

            let server = tokio::spawn(async move {
                read_one_http_request(&mut peer).await;
                if unified_delay {
                    peer.write_all(
                        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .expect("write 1st 204");
                    read_one_http_request(&mut peer).await;
                }
                peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .expect("write final 204");
                let mut trailing = [0u8; 32];
                let eof = tokio::time::timeout(Duration::from_secs(10), peer.read(&mut trailing))
                    .await
                    .expect("peer must observe client write shutdown")
                    .expect("clean write EOF");
                assert_eq!(eof, 0, "unified_delay={unified_delay}: expected clean EOF");
                peer.shutdown().await.expect("peer shutdown");
            });

            let elapsed = run_http_probe(
                ProbeStream::Carrier(carrier),
                &url,
                &hc,
                "weneed-test",
                started,
                deadline,
                &cancel,
            )
            .await
            .expect("probe succeeds");
            assert!(elapsed < 15_000, "unexpected elapsed {elapsed}ms");
            server.await.expect("server observed clean EOF");
        }
    }

    #[tokio::test]
    async fn https_probe_over_carrier_flushes_inner_close_notify_and_outer_eof() {
        use rustls::pki_types::{PrivateKeyDer, ServerName};
        use weneed_stream_transport::reality_async::RustlsAsyncStream;

        let cert = rcgen::generate_simple_self_signed(vec!["probe.test".to_owned()])
            .expect("generate test cert");
        let certs = vec![cert.cert.der().clone()];
        let key =
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("server private key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert"),
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).expect("add root");
        let cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("client TLS 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let (carrier, peer) = duplex_carrier(16 * 1024);
        let sni = ServerName::try_from("probe.test".to_owned()).expect("sni");
        let cli_conn = ClientConnection::new(cli_cfg, sni).expect("client tls");
        let mut probe = ProbeStream::CarrierTls {
            io: carrier,
            tls: Box::new(cli_conn),
        };
        let url = parse_probe_url("https://probe.test/generate_204").expect("https probe url");
        let hc = NativeHealthCheckPlan::default();
        let cancel = CancellationToken::new();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(15);

        let server = tokio::spawn(async move {
            let conn = rustls::ServerConnection::new(srv_cfg).expect("server tls");
            let mut tls = RustlsAsyncStream::new(peer, conn);
            tls.complete_server_handshake()
                .await
                .expect("server TLS handshake");
            let mut req = Vec::new();
            let mut buf = [0u8; 512];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut buf).await.expect("read https probe");
                assert_ne!(n, 0);
                req.extend_from_slice(&buf[..n]);
            }
            tls.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("write https 204");
            tls.flush().await.expect("flush https 204");
            let eof = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut buf))
                .await
                .expect("server must receive inner TLS close_notify")
                .expect("inner TLS must end cleanly without UnexpectedEof");
            assert_eq!(eof, 0, "expected clean TLS close_notify EOF");
            tls.shutdown().await.expect("server TLS shutdown");
        });

        probe
            .complete_tls_handshake(deadline, &cancel)
            .await
            .expect("client TLS handshake");
        run_http_probe(probe, &url, &hc, "weneed-test", started, deadline, &cancel)
            .await
            .expect("https probe succeeds");
        server.await.expect("server verified clean inner TLS close");
    }

    #[tokio::test]
    async fn http_probe_graceful_close_respects_bounded_timeout_when_peer_stalls() {
        let (carrier, mut peer) = duplex_carrier(4096);
        let url = parse_probe_url("http://probe.test/generate_204").expect("probe url");
        let hc = NativeHealthCheckPlan::default();
        let cancel = CancellationToken::new();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(30);
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<usize>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            read_one_http_request(&mut peer).await;
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("write 204");
            let mut buf = [0u8; 32];
            let n = peer.read(&mut buf).await.expect("read client write EOF");
            let _ = eof_tx.send(n);
            let _ = release_rx.await;
        });

        let probe_res = tokio::time::timeout(
            Duration::from_secs(10),
            run_http_probe(
                ProbeStream::Carrier(carrier),
                &url,
                &hc,
                "weneed-test",
                started,
                deadline,
                &cancel,
            ),
        )
        .await
        .expect("stalled peer must not hang probe until the 30s probe deadline")
        .expect("probe result must remain Ok when close drain times out");
        assert!(probe_res < 10_000, "unexpected elapsed {probe_res}ms");
        assert_eq!(
            eof_rx.await.expect("peer observed client EOF"),
            0,
            "write shutdown must still be delivered to a stalled peer"
        );
        let _ = release_tx.send(());
        server.await.expect("server task exit");
    }

    #[tokio::test]
    async fn http_probe_graceful_close_aborts_immediately_when_cancelled() {
        let (carrier, mut peer) = duplex_carrier(4096);
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let _ = peer.read(&mut buf).await;
            let _ = eof_tx.send(());
            let _ = release_rx.await;
        });

        let mut probe = ProbeStream::Carrier(carrier);
        let cancel_trigger = cancel.clone();
        let canceller = tokio::spawn(async move {
            let _ = eof_rx.await;
            cancel_trigger.cancel();
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            probe.close_gracefully(deadline, &cancel),
        )
        .await
        .expect("cancelled graceful close must return promptly");
        let _ = release_tx.send(());
        canceller.await.expect("canceller exit");
        server.await.expect("server exit");
    }
}
