// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use weneed_config_adapter::{NativeTrustPlan, TlsMaterial};
use weneed_platform_net::platform_network::{
    PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;

use crate::live_reload::{LiveReloadRegistry, build_trust_root_store};
use crate::raw_tls_config::{CERTIFICATE_FILE_LIMIT, certificates, read_material};
use crate::simple_tls::{CertAsyncStream, CertUrlTransport, SimpleClientTlsStream};

mod dispatch;

const MAX_CERT_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_CERT_HTTP_BODY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
pub enum CertHttpTrust {
    Default,
    CustomCaPem(Vec<CertificateDer<'static>>),
}

impl CertHttpTrust {
    /// Parses optional inline/file PEM CA material for certificate HTTP requests.
    ///
    /// # Errors
    ///
    /// Returns an error string if reading the file fails or the PEM contains no
    /// valid certificates.
    pub fn from_tls_material(material: Option<&TlsMaterial>) -> Result<Self, String> {
        let Some(mat) = material else {
            return Ok(Self::Default);
        };
        let bytes = match mat {
            TlsMaterial::Inline(p) => zeroize::Zeroizing::new(p.as_bytes().to_vec()),
            TlsMaterial::File(path) => read_material(path, CERTIFICATE_FILE_LIMIT)
                .map_err(|err| format!("failed to read custom CA certificate: {err}"))?,
        };
        let certs = certificates(&bytes, 16)
            .map_err(|err| format!("invalid custom CA certificate PEM: {err}"))?;
        if certs.is_empty() {
            return Err("custom CA certificate PEM contains no certificates".to_owned());
        }
        Ok(Self::CustomCaPem(certs))
    }
}

#[derive(Debug)]
pub struct CertHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

impl CertHttpResponse {
    pub fn header_first(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .get(lower_name)
            .and_then(|vals| vals.first())
            .map(String::as_str)
    }

    /// Decodes the response body bytes as UTF-8.
    ///
    /// # Errors
    ///
    /// Returns an error string if the response body is not valid UTF-8.
    pub fn body_str(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.body)
            .map_err(|_| "HTTP response body is not valid UTF-8".to_owned())
    }
}

#[derive(Clone)]
pub struct CertHttpClient {
    pub platform: PlatformNetwork,
    pub live_reload: Option<Arc<LiveReloadRegistry>>,
    pub transport: Option<Arc<dyn CertUrlTransport>>,
    pub detour_index: Option<usize>,
    pub domain_resolver: Option<DnsResolverId>,
    pub user_agent: Box<str>,
    pub trust: CertHttpTrust,
}

impl CertHttpClient {
    async fn dial_stream_internal(
        &self,
        url: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn CertAsyncStream>, String> {
        if let Some(transport) = &self.transport {
            return transport
                .dial_url(
                    url,
                    self.domain_resolver,
                    self.detour_index,
                    deadline,
                    cancel,
                )
                .await;
        }
        let parsed = ParsedCertUrl::parse(url)?;
        let ip: IpAddr = if parsed.host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            parsed
                .host
                .parse::<IpAddr>()
                .map_err(|_| format!("direct cert HTTP requires IP host or injected transport: '{}'", parsed.host))?
        };
        let target = SocketAddr::new(ip, parsed.port);
        let check = || {
            if cancel.is_cancelled() {
                Err(PlatformNetworkError::Cancelled)
            } else if Instant::now() >= deadline {
                Err(PlatformNetworkError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        let (tcp, _lease) = self
            .platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                check,
                cancel.cancelled(),
                None,
            )
            .await
            .map_err(|e| format!("direct cert HTTP TCP connect failed: {e}"))?;
        Ok(Box::new(tcp))
    }

    /// Executes an HTTP/1.1 request (optionally over TLS) with deadline and cancellation bounds.
    ///
    /// # Errors
    ///
    /// Returns an error string on invalid URL, connection/TLS handshake failure,
    /// timeout, cancellation, oversized headers/body, or malformed HTTP framing.
    pub async fn request(
        &self,
        method: &str,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<CertHttpResponse, String> {
        let parsed = ParsedCertUrl::parse(url)?;
        let deadline = Instant::now() + timeout;
        let mut carrier = self.open_carrier(url, &parsed, deadline, cancel).await?;
        let req = self.encode_http_request(method, &parsed, extra_headers, body);
        write_all_deadline(&mut carrier, &req, deadline, cancel).await?;
        Self::finish_request(method, carrier, deadline, cancel).await
    }

    async fn finish_request(
        method: &str,
        mut carrier: Carrier,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<CertHttpResponse, String> {
        flush_deadline(&mut carrier, deadline, cancel).await?;

        let (header_buf, header_end) = read_http_headers(&mut carrier, deadline, cancel).await?;
        let head_bytes = header_buf
            .get(..header_end)
            .ok_or_else(|| "HTTP header boundary out of range".to_owned())?;
        let head_text = std::str::from_utf8(head_bytes)
            .map_err(|_| "HTTP response headers not UTF-8".to_owned())?;
        let leftover = header_buf.get(header_end + 4..).unwrap_or_default();

        let (status, headers, content_length, chunked) = parse_response_headers(head_text)?;

        let body = if method.eq_ignore_ascii_case("HEAD")
            || matches!(status, 204 | 304)
            || content_length == Some(0)
        {
            Vec::new()
        } else {
            if let Some(len) = content_length
                && len > MAX_CERT_HTTP_BODY_BYTES
            {
                return Err("HTTP response body exceeds 2 MiB limit".to_owned());
            }
            if chunked {
                read_chunked_body(&mut carrier, leftover, deadline, cancel).await?
            } else if let Some(len) = content_length {
                read_exact_body(&mut carrier, leftover, len, deadline, cancel).await?
            } else {
                read_eof_body(&mut carrier, leftover, deadline, cancel).await?
            }
        };

        Ok(CertHttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn open_carrier(
        &self,
        url: &str,
        parsed: &ParsedCertUrl,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn CertAsyncStream>, String> {
        let stream = self.dial_stream_internal(url, deadline, cancel).await?;
        if !parsed.https {
            return Ok(stream);
        }
        let tls_cfg = self.build_tls_config()?;
        let server_name = parsed
            .host
            .parse::<IpAddr>()
            .map(|ip| ServerName::IpAddress(ip.to_canonical().into()))
            .or_else(|_| ServerName::try_from(parsed.host.clone()))
            .map_err(|_| format!("invalid TLS SNI '{}'", parsed.host))?;
        if let Some(transport) = &self.transport {
            return transport
                .wrap_client_tls(stream, tls_cfg, server_name, deadline, cancel)
                .await;
        }
        let client_conn = ClientConnection::new(Arc::clone(&tls_cfg), server_name)
            .map_err(|err| format!("failed to create TLS client connection: {err}"))?;
        let mut tls_stream = SimpleClientTlsStream::new(stream, client_conn);
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err("cancelled during cert HTTP TLS handshake".to_owned()),
            () = tokio::time::sleep_until(deadline.into()) => return Err("cert HTTP TLS handshake timed out".to_owned()),
            res = tls_stream.complete_handshake() => {
                res.map_err(|err| format!("cert HTTP TLS handshake failed: {err}"))?;
            }
        }
        Ok(Box::new(tls_stream))
    }

    fn encode_http_request(
        &self,
        method: &str,
        parsed: &ParsedCertUrl,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut req = Vec::with_capacity(512 + body.map_or(0, <[u8]>::len));
        req.extend_from_slice(method.as_bytes());
        req.push(b' ');
        req.extend_from_slice(parsed.path_and_query.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(parsed.host_header.as_bytes());
        req.extend_from_slice(b"\r\nConnection: close\r\nAccept-Encoding: identity\r\n");

        let mut has_ua = false;
        for (name, val) in extra_headers {
            if name.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            req.extend_from_slice(name.as_bytes());
            req.extend_from_slice(b": ");
            req.extend_from_slice(val.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
        if !has_ua {
            req.extend_from_slice(b"User-Agent: ");
            req.extend_from_slice(self.user_agent.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
        if let Some(payload) = body {
            req.extend_from_slice(format!("Content-Length: {}\r\n", payload.len()).as_bytes());
        } else if method.eq_ignore_ascii_case("POST") {
            req.extend_from_slice(b"Content-Length: 0\r\n");
        }
        req.extend_from_slice(b"\r\n");
        if let Some(payload) = body {
            req.extend_from_slice(payload);
        }
        req
    }

    fn build_tls_config(&self) -> Result<Arc<ClientConfig>, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let time_provider = self.live_reload.as_ref().map_or_else(
            || Arc::new(rustls::time_provider::DefaultTimeProvider) as Arc<dyn rustls::time_provider::TimeProvider>,
            |reg| reg.time_provider(),
        );
        let builder = ClientConfig::builder_with_details(Arc::clone(&provider), time_provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("failed to init TLS protocol versions: {err}"))?;
        let mut cfg = match &self.trust {
            CertHttpTrust::Default => {
                if let Some(reg) = &self.live_reload {
                    let verifier = reg
                        .default_trust_verifier(&provider)
                        .map_err(|err| format!("default trust verifier failed: {err}"))?;
                    builder
                        .dangerous()
                        .with_custom_certificate_verifier(verifier)
                        .with_no_client_auth()
                } else {
                    let roots = build_trust_root_store(&NativeTrustPlan::default())
                        .map_err(|err| format!("failed to load trust roots: {err}"))?;
                    builder.with_root_certificates(roots).with_no_client_auth()
                }
            }
            CertHttpTrust::CustomCaPem(certs) => {
                let mut roots = RootCertStore::empty();
                for cert in certs {
                    roots
                        .add(cert.clone())
                        .map_err(|err| format!("invalid custom CA root cert: {err}"))?;
                }
                builder.with_root_certificates(roots).with_no_client_auth()
            }
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

type Carrier = Box<dyn CertAsyncStream>;

struct ParsedCertUrl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_nonzero_ascii_port(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid URL port '{port_str}'"));
    }
    port_str
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| format!("URL port out of range 1..=65535: '{port_str}'"))
}

impl ParsedCertUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(format!("invalid HTTP URL '{raw}'"));
        }
        let parsed: http::Uri = raw
            .parse()
            .map_err(|_| format!("invalid HTTP URL '{raw}'"))?;
        let scheme = parsed.scheme_str().unwrap_or("");
        let (https, default_port) = if scheme.eq_ignore_ascii_case("https") {
            (true, 443u16)
        } else if scheme.eq_ignore_ascii_case("http") {
            (false, 80u16)
        } else {
            return Err(format!("unsupported URL scheme '{scheme}'"));
        };
        let auth = parsed
            .authority()
            .ok_or_else(|| format!("URL missing authority: '{raw}'"))?;
        let auth_str = auth.as_str();
        if auth_str.is_empty() || auth_str.contains('@') || auth.host().is_empty() {
            return Err(format!("invalid URL authority in '{raw}'"));
        }
        let (host, host_raw, port) = if let Some(after_open) = auth_str.strip_prefix('[') {
            let Some((ip_text, tail)) = after_open.split_once(']') else {
                return Err(format!("malformed IPv6 host in '{raw}'"));
            };
            if ip_text.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("invalid IPv6 host in '{raw}'"));
            }
            let port = if tail.is_empty() {
                default_port
            } else {
                let port_str = tail
                    .strip_prefix(':')
                    .ok_or_else(|| format!("invalid host suffix in '{raw}'"))?;
                parse_nonzero_ascii_port(port_str)?
            };
            (ip_text.to_owned(), format!("[{ip_text}]"), port)
        } else {
            if auth_str.contains(['[', ']']) {
                return Err(format!("malformed host in '{raw}'"));
            }
            if let Some((host_part, port_str)) = auth_str.split_once(':') {
                if host_part.is_empty() {
                    return Err(format!("URL missing host: '{raw}'"));
                }
                let port = parse_nonzero_ascii_port(port_str)?;
                (host_part.to_owned(), host_part.to_owned(), port)
            } else {
                (auth_str.to_owned(), auth_str.to_owned(), default_port)
            }
        };
        let host_header = if port == default_port {
            host_raw
        } else {
            format!("{host_raw}:{port}")
        };
        let path_and_query = parsed
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
        Ok(Self {
            https,
            host,
            port,
            host_header,
            path_and_query,
        })
    }
}

type ParsedHttpHeaders = (u16, BTreeMap<String, Vec<String>>, Option<u64>, bool);

async fn read_http_headers(
    carrier: &mut Carrier,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(Vec<u8>, usize), String> {
    let mut header_buf = Vec::with_capacity(2048);
    loop {
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((header_buf, pos));
        }
        if header_buf.len() >= MAX_CERT_HTTP_HEADER_BYTES {
            return Err("HTTP response headers exceed limit".to_owned());
        }
        let mut tmp = [0u8; 4096];
        let n = read_deadline(carrier, &mut tmp, deadline, cancel).await?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP response headers".to_owned());
        }
        let chunk = tmp
            .get(..n)
            .ok_or_else(|| "HTTP header read length overflow".to_owned())?;
        header_buf.extend_from_slice(chunk);
    }
}

fn parse_response_headers(head_text: &str) -> Result<ParsedHttpHeaders, String> {
    let mut lines = head_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let status = parse_status_line(status_line)?;

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
        let val = val.trim().to_owned();
        if lower == "content-length" {
            let len = val
                .parse::<u64>()
                .map_err(|_| "invalid HTTP Content-Length".to_owned())?;
            if content_length.is_some_and(|prev| prev != len) {
                return Err("conflicting HTTP Content-Length".to_owned());
            }
            content_length = Some(len);
        } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
        headers.entry(lower).or_default().push(val);
    }
    Ok((status, headers, content_length, chunked))
}

fn parse_status_line(line: &str) -> Result<u16, String> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP status version".to_owned())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("expected HTTP/1.x status line, got '{version}'"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))
}

async fn write_all_deadline(
    stream: &mut Carrier,
    data: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("cancelled writing HTTP request".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("HTTP write timed out".to_owned()),
        res = stream.write_all(data) => res.map_err(|e| format!("HTTP write failed: {e}")),
    }
}

async fn flush_deadline(
    stream: &mut Carrier,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("cancelled flushing HTTP request".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("HTTP flush timed out".to_owned()),
        res = stream.flush() => res.map_err(|e| format!("HTTP flush failed: {e}")),
    }
}

async fn read_deadline(
    stream: &mut Carrier,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<usize, String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("cancelled reading HTTP response".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("HTTP read timed out".to_owned()),
        res = stream.read(buf) => res.map_err(|e| format!("HTTP read failed: {e}")),
    }
}

async fn read_exact_body(
    stream: &mut Carrier,
    leftover: &[u8],
    expected: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let target = usize::try_from(expected).map_err(|_| "Content-Length overflow".to_owned())?;
    if leftover.len() > target {
        return Err("excess HTTP bytes beyond Content-Length".to_owned());
    }
    let mut out = Vec::with_capacity(target.min(1024 * 1024));
    out.extend_from_slice(leftover);
    while out.len() < target {
        let mut buf = [0u8; 8192];
        let want = (target - out.len()).min(buf.len());
        let slice = buf
            .get_mut(..want)
            .ok_or_else(|| "HTTP body read slice out of range".to_owned())?;
        let n = read_deadline(stream, slice, deadline, cancel).await?;
        if n == 0 {
            return Err("truncated HTTP body before Content-Length".to_owned());
        }
        let chunk = buf
            .get(..n)
            .ok_or_else(|| "HTTP body read length overflow".to_owned())?;
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

async fn read_eof_body(
    stream: &mut Carrier,
    leftover: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    if leftover.len() as u64 > MAX_CERT_HTTP_BODY_BYTES {
        return Err("HTTP response body exceeds 2 MiB limit".to_owned());
    }
    let mut out = leftover.to_vec();
    let mut buf = [0u8; 8192];
    loop {
        let n = read_deadline(stream, &mut buf, deadline, cancel).await?;
        if n == 0 {
            return Ok(out);
        }
        if (out.len() + n) as u64 > MAX_CERT_HTTP_BODY_BYTES {
            return Err("HTTP response body exceeds 2 MiB limit".to_owned());
        }
        let chunk = buf
            .get(..n)
            .ok_or_else(|| "HTTP EOF body read length overflow".to_owned())?;
        out.extend_from_slice(chunk);
    }
}

async fn read_chunked_body(
    stream: &mut Carrier,
    leftover: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let mut raw = leftover.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            let tail = raw.get(pos..).unwrap_or_default();
            if let Some(rel) = tail.windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if tail.len() > 1024 {
                return Err("HTTP chunk size line too long".to_owned());
            }
            let mut tmp = [0u8; 4096];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err("truncated HTTP chunked response".to_owned());
            }
            let chunk = tmp
                .get(..n)
                .ok_or_else(|| "HTTP chunked header read length overflow".to_owned())?;
            raw.extend_from_slice(chunk);
        };
        let size_bytes = raw
            .get(pos..line_end)
            .ok_or_else(|| "HTTP chunk size slice out of range".to_owned())?;
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| "non-UTF8 HTTP chunk size".to_owned())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| "invalid HTTP chunk hex size".to_owned())?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if (out.len() as u64).saturating_add(chunk_len as u64) > MAX_CERT_HTTP_BODY_BYTES {
            return Err("HTTP chunked body exceeds 2 MiB limit".to_owned());
        }
        while raw.len().saturating_sub(pos) < chunk_len + 2 {
            let mut tmp = [0u8; 8192];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err("truncated HTTP chunk payload".to_owned());
            }
            let chunk = tmp
                .get(..n)
                .ok_or_else(|| "HTTP chunk payload read length overflow".to_owned())?;
            raw.extend_from_slice(chunk);
        }
        let payload = raw
            .get(pos..pos + chunk_len)
            .ok_or_else(|| "HTTP chunk payload slice out of range".to_owned())?;
        out.extend_from_slice(payload);
        pos += chunk_len;
        if raw.get(pos..pos + 2) != Some(b"\r\n".as_slice()) {
            return Err("missing CRLF after HTTP chunk payload".to_owned());
        }
        pos += 2;
        if pos > 65536 {
            raw.drain(..pos);
            pos = 0;
        }
    }
}

/// Returns default DNS resolvers for DNS-01 propagation prechecks when omitted.
#[must_use]
pub fn default_dns01_resolvers(use_system_resolv_conf: bool) -> Vec<SocketAddr> {
    let mut resolvers = Vec::new();
    #[cfg(unix)]
    if use_system_resolv_conf
        && let Ok(content) = std::fs::read_to_string("/etc/resolv.conf")
    {
        for raw_line in content.lines() {
            let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            if parts.next() == Some("nameserver")
                && let Some(addr_str) = parts.next()
                && let Ok(ip) = addr_str.parse::<IpAddr>()
            {
                let sock = SocketAddr::new(ip.to_canonical(), 53);
                if !resolvers.contains(&sock) {
                    resolvers.push(sock);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = use_system_resolv_conf;
    if resolvers.is_empty() {
        resolvers.push(SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)));
        resolvers.push(SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)));
    }
    resolvers
}

/// Queries an upstream DNS resolver for `fqdn` TXT records, routing via TCP DNS over
/// `http.detour` when configured or direct UDP (with TCP TC=1 fallback) otherwise.
///
/// # Errors
///
/// Returns an error string if the query cannot be built, dialed, sent, or parsed.
pub async fn query_dns_txt_records_with_client(
    http: &CertHttpClient,
    server: SocketAddr,
    fqdn: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<String>, String> {
    if http.detour_index.is_none() {
        return query_dns_txt_records_with_platform(&http.platform, server, fqdn, timeout, cancel)
            .await;
    }

    let mut rng_id = [0u8; 2];
    SystemRandom::new()
        .fill(&mut rng_id)
        .map_err(|_| "DNS query ID generation failed".to_owned())?;
    let txid = u16::from_be_bytes(rng_id);
    let packet = build_dns_txt_query(txid, fqdn)?;
    let packet_len = u16::try_from(packet.len())
        .map_err(|_| "DNS-01 TXT query packet exceeds u16 length".to_owned())?;
    let deadline = Instant::now() + timeout;
    let url = match server.ip().to_canonical() {
        IpAddr::V4(v4) => format!("http://{v4}:{}/", server.port()),
        IpAddr::V6(v6) => format!("http://[{v6}]:{}/", server.port()),
    };
    let mut tcp = http.dial_stream_internal(&url, deadline, cancel).await?;

    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&packet_len.to_be_bytes());
    frame.extend_from_slice(&packet);
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("detour TCP DNS-01 TXT cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => return Err("detour TCP DNS-01 TXT write timed out".to_owned()),
        res = async {
            tcp.write_all(&frame).await?;
            tcp.flush().await
        } => res.map_err(|e| format!("detour TCP DNS write failed: {e}"))?,
    }

    let mut hdr = [0u8; 2];
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("detour TCP DNS-01 TXT cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => return Err("detour TCP DNS-01 TXT read len timed out".to_owned()),
        res = tcp.read_exact(&mut hdr) => {
            res.map_err(|e| format!("detour TCP DNS read len failed: {e}"))?;
        }
    }
    let msg_len = usize::from(u16::from_be_bytes(hdr));
    if !(12..=65535).contains(&msg_len) {
        return Err("invalid detour TCP DNS response length".to_owned());
    }
    let mut tcp_buf = vec![0u8; msg_len];
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("detour TCP DNS-01 TXT cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => return Err("detour TCP DNS-01 TXT read body timed out".to_owned()),
        res = tcp.read_exact(&mut tcp_buf) => {
            res.map_err(|e| format!("detour TCP DNS read body failed: {e}"))?;
        }
    }
    parse_dns_txt_response(txid, &tcp_buf)
}

/// Queries an upstream UDP (with TCP fallback on TC=1) DNS resolver for `fqdn` TXT records.
///
/// # Errors
///
/// Returns an error string if the DNS query fails or times out.
pub async fn query_dns_txt_records(
    server: SocketAddr,
    fqdn: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<String>, String> {
    let platform = PlatformNetwork::default();
    query_dns_txt_records_with_platform(&platform, server, fqdn, timeout, cancel).await
}

/// Queries an upstream UDP (with TCP fallback on TC=1) DNS resolver using `platform`.
///
/// # Errors
///
/// Returns an error string if socket setup, I/O, timeout, or DNS decoding fails.
pub async fn query_dns_txt_records_with_platform(
    platform: &PlatformNetwork,
    server: SocketAddr,
    fqdn: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<String>, String> {
    platform
        .check_tun_self_loop(server.ip())
        .map_err(|e| format!("DNS-01 TXT query blocked on TUN self-loop: {e}"))?;
    let mut rng_id = [0u8; 2];
    SystemRandom::new()
        .fill(&mut rng_id)
        .map_err(|_| "DNS query ID generation failed".to_owned())?;
    let txid = u16::from_be_bytes(rng_id);
    let packet = build_dns_txt_query(txid, fqdn)?;

    let bind_addr = if server.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let deadline = Instant::now() + timeout;
    let std_sock = platform
        .create_bound_udp(PlatformNetworkPurpose::FreedomUdp, bind_addr, deadline, cancel)
        .map_err(|e| format!("failed to bind UDP socket for DNS-01 precheck: {e}"))?;
    std_sock
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set UDP socket nonblocking for DNS-01 precheck: {e}"))?;
    let sock = UdpSocket::from_std(std_sock)
        .map_err(|e| format!("failed to wrap UDP socket for DNS-01 precheck: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("failed to connect UDP socket to {server}: {e}"))?;
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("DNS-01 TXT query cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => return Err("DNS-01 TXT send timed out".to_owned()),
        res = sock.send(&packet) => {
            res.map_err(|e| format!("UDP DNS-01 TXT send failed: {e}"))?;
        }
    }
    let mut recv_buf = vec![0u8; 4096];
    let n = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("DNS-01 TXT recv cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => return Err("DNS-01 TXT recv timed out".to_owned()),
        res = sock.recv(&mut recv_buf) => res.map_err(|e| format!("UDP DNS-01 TXT recv failed: {e}"))?,
    };
    let resp = recv_buf
        .get(..n)
        .ok_or_else(|| "UDP DNS recv length overflow".to_owned())?;
    if resp.len() >= 12 && resp.get(2).is_some_and(|b| (b & 0x02) != 0) {
        // Truncated (TC=1): fall back to TCP DNS via PlatformNetwork escape path
        let _permit = platform
            .reserve_outbound_socket()
            .map_err(|e| format!("TCP DNS socket budget failed: {e}"))?;
        let check = || {
            if cancel.is_cancelled() {
                Err(weneed_platform_net::platform_network::PlatformNetworkError::Cancelled)
            } else if Instant::now() >= deadline {
                Err(weneed_platform_net::platform_network::PlatformNetworkError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        let (mut tcp, _lease) = platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                server,
                None,
                deadline,
                check,
                cancel.cancelled(),
                None,
            )
            .await
            .map_err(|e| format!("TCP DNS connect failed: {e}"))?;
        return query_tcp_dns_txt_exchange(&mut tcp, &packet, txid, deadline, cancel).await;
    }
    parse_dns_txt_response(txid, resp)
}

async fn query_tcp_dns_txt_exchange(
    tcp: &mut tokio::net::TcpStream,
    packet: &[u8],
    txid: u16,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<String>, String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("TCP DNS-01 TXT exchange cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("TCP DNS-01 TXT exchange timed out".to_owned()),
        res = query_tcp_dns_txt_io(tcp, packet, txid) => res,
    }
}

async fn query_tcp_dns_txt_io(
    tcp: &mut tokio::net::TcpStream,
    packet: &[u8],
    txid: u16,
) -> Result<Vec<String>, String> {
    let packet_len = u16::try_from(packet.len())
        .map_err(|_| "TCP DNS query packet exceeds u16 length".to_owned())?;
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&packet_len.to_be_bytes());
    frame.extend_from_slice(packet);
    tcp.write_all(&frame)
        .await
        .map_err(|e| format!("TCP DNS write failed: {e}"))?;
    tcp.flush()
        .await
        .map_err(|e| format!("TCP DNS flush failed: {e}"))?;
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("TCP DNS read len failed: {e}"))?;
    let msg_len = usize::from(u16::from_be_bytes(hdr));
    if !(12..=65535).contains(&msg_len) {
        return Err("invalid TCP DNS response length".to_owned());
    }
    let mut tcp_buf = vec![0u8; msg_len];
    tcp.read_exact(&mut tcp_buf)
        .await
        .map_err(|e| format!("TCP DNS read body failed: {e}"))?;
    parse_dns_txt_response(txid, &tcp_buf)
}

fn build_dns_txt_query(txid: u16, fqdn: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in fqdn.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{fqdn}'"));
        }
        let label_len =
            u8::try_from(label.len()).map_err(|_| format!("invalid DNS label in '{fqdn}'"))?;
        out.push(label_len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(out)
}

fn skip_dns_name(msg: &[u8], mut offset: usize) -> Result<usize, String> {
    for _ in 0..128 {
        let Some(&len) = msg.get(offset) else {
            return Err("truncated DNS name".to_owned());
        };
        if (len & 0xC0) == 0xC0 {
            if offset + 2 > msg.len() {
                return Err("truncated DNS pointer".to_owned());
            }
            return Ok(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("invalid DNS label flags".to_owned());
        }
        offset += 1;
        if len == 0 {
            return Ok(offset);
        }
        offset += usize::from(len);
    }
    Err("DNS name compression loop".to_owned())
}

fn parse_dns_txt_response(expected_txid: u16, msg: &[u8]) -> Result<Vec<String>, String> {
    let Some(header) = msg.first_chunk::<12>() else {
        return Err("truncated DNS header".to_owned());
    };
    let id = u16::from_be_bytes([header[0], header[1]]);
    if id != expected_txid {
        return Err("DNS response ID mismatch".to_owned());
    }
    let rcode = header[3] & 0x0F;
    if rcode != 0 {
        return Ok(Vec::new());
    }
    let qdcount = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let ancount = usize::from(u16::from_be_bytes([header[6], header[7]]));
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(msg, off)?;
        if off + 4 > msg.len() {
            return Err("truncated DNS question".to_owned());
        }
        off += 4;
    }
    let mut txts = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        off = skip_dns_name(msg, off)?;
        let Some(rr_hdr) = msg.get(off..).and_then(<[u8]>::first_chunk::<10>) else {
            return Err("truncated DNS answer RR".to_owned());
        };
        let rtype = u16::from_be_bytes([rr_hdr[0], rr_hdr[1]]);
        let rdlength = usize::from(u16::from_be_bytes([rr_hdr[8], rr_hdr[9]]));
        off += 10;
        let Some(rdata) = msg.get(off..off + rdlength) else {
            return Err("truncated DNS answer RDATA".to_owned());
        };
        if rtype == 16 {
            let mut rpos = 0usize;
            let mut joined = String::new();
            while let Some(&seg_len_byte) = rdata.get(rpos) {
                let seg_len = usize::from(seg_len_byte);
                rpos += 1;
                let Some(seg) = rdata.get(rpos..rpos + seg_len) else {
                    break;
                };
                if let Ok(piece) = std::str::from_utf8(seg) {
                    joined.push_str(piece);
                }
                rpos += seg_len;
            }
            txts.push(joined);
        }
        off += rdlength;
    }
    Ok(txts)
}

#[cfg(test)]
mod tests {
    use super::ParsedCertUrl;

    #[test]
    fn parsed_cert_url_validates_ports_userinfo_and_ipv6_strictly() {
        let https = ParsedCertUrl::parse("https://acme.example/directory").expect("default https");
        assert!(https.https);
        assert_eq!(https.host, "acme.example");
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header, "acme.example");

        let v6 = ParsedCertUrl::parse("http://[::1]:14000/dir").expect("ipv6 explicit port");
        assert!(!v6.https);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 14000);
        assert_eq!(v6.host_header, "[::1]:14000");

        let v6_default = ParsedCertUrl::parse("HTTPS://[2001:db8::1]/dir").expect("ipv6 default");
        assert!(v6_default.https);
        assert_eq!(v6_default.host, "2001:db8::1");
        assert_eq!(v6_default.port, 443);
        assert_eq!(v6_default.host_header, "[2001:db8::1]");

        for bad in [
            "https://acme.example:0/dir",
            "https://acme.example:65536/dir",
            "https://acme.example:abc/dir",
            "https://acme.example:+443/dir",
            "https://acme.example:/dir",
            "https://[::1]:0/dir",
            "https://[::1]:99999/dir",
            "https://[::1]:+443/dir",
            "https://[::1]garbage/dir",
            "https://[::1]garbage:443/dir",
            "https://[not-ipv6]/dir",
            "https://user:pass@acme.example/dir",
            "https://:443/dir",
            "ftp://acme.example/dir",
        ] {
            assert!(
                ParsedCertUrl::parse(bad).is_err(),
                "expected ParsedCertUrl::parse to reject {bad:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/tcp_dns_fallback_tests.rs"]
mod tcp_dns_fallback_tests;
