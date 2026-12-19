// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 unauthenticated HTTP/3 masquerade responders (`404`, `string`, `file`, `proxy`).

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::{
    Hysteria2Masquerade, Hysteria2MasqueradeProxyPlan, Hysteria2MasqueradeProxyTarget,
    RemoteOrigin,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, ResolveQuery};

use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::tls_bridge::{RemoteTlsClientOptions, build_remote_tls_client_config};
use crate::server_resolution::ServerResolutionBackend;
use crate::{PlatformNetwork, PlatformNetworkPurpose};

const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROXY_HEAD_BYTES: usize = 64 * 1024;
const PROXY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct MasqueradeResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl MasqueradeResponse {
    fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"404 page not found\n"),
        }
    }

    fn bad_gateway() -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"502 bad gateway\n"),
        }
    }
}

#[derive(Clone)]
pub enum PreparedMasquerade {
    NotFound,
    String {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    },
    File {
        root: PathBuf,
    },
    Proxy {
        target: Hysteria2MasqueradeProxyTarget,
        rewrite_host: bool,
        x_forwarded: bool,
        tls_config: Option<Arc<ClientConfig>>,
        tls_server_name: Option<Box<str>>,
        require_tls13: bool,
    },
}

impl PreparedMasquerade {
    /// Builds a prepared masquerade responder from a validated configuration plan.
    ///
    /// # Errors
    /// Returns an error string if the configured HTTP status, headers, or upstream TLS settings are invalid.
    pub fn from_plan(plan: &Hysteria2Masquerade) -> Result<Self, String> {
        match plan {
            Hysteria2Masquerade::NotFound => Ok(Self::NotFound),
            Hysteria2Masquerade::String {
                status_code,
                headers,
                content,
            } => {
                let status = StatusCode::from_u16(*status_code)
                    .map_err(|_| format!("invalid masquerade HTTP status {status_code}"))?;
                let mut hmap = HeaderMap::new();
                for (name, values) in headers {
                    let hname = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| format!("invalid masquerade header '{name}'"))?;
                    for v in values {
                        let hval = HeaderValue::from_str(v)
                            .map_err(|_| format!("invalid masquerade header value for '{name}'"))?;
                        hmap.append(hname.clone(), hval);
                    }
                }
                Ok(Self::String {
                    status,
                    headers: hmap,
                    body: Bytes::copy_from_slice(content.as_bytes()),
                })
            }
            Hysteria2Masquerade::File { directory } => Ok(Self::File {
                root: directory.clone(),
            }),
            Hysteria2Masquerade::Proxy(proxy) => {
                let Hysteria2MasqueradeProxyPlan {
                    target,
                    rewrite_host,
                    x_forwarded,
                    tls,
                } = proxy.as_ref();
                let tls_config = match target {
                    Hysteria2MasqueradeProxyTarget::Url { origin, .. } if origin.https => {
                        Some(
                            build_remote_tls_client_config(
                                tls.as_ref(),
                                &RemoteTlsClientOptions {
                                    is_initial_origin: true,
                                    force_tls13: false,
                                    default_alpn: vec![b"http/1.1".to_vec()],
                                    disable_sni: false,
                                    apply_http1_browser_profile: true,
                                },
                            )
                            .map_err(|e| format!("masquerade proxy TLS init failed: {e}"))?,
                        )
                    }
                    _ => None,
                };
                let tls_server_name = tls.as_ref().and_then(|t| t.server_name.clone());
                let require_tls13 = tls
                    .as_ref()
                    .is_some_and(|t| t.versions == weneed_config_adapter::TlsVersions::Tls13);
                Ok(Self::Proxy {
                    target: target.clone(),
                    rewrite_host: *rewrite_host,
                    x_forwarded: *x_forwarded,
                    tls_config,
                    tls_server_name,
                    require_tls13,
                })
            }
        }
    }

    pub async fn respond(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        peer_addr: SocketAddr,
        network: Option<(&PlatformNetwork, &ServerResolutionBackend)>,
    ) -> MasqueradeResponse {
        match self {
            Self::NotFound => MasqueradeResponse::not_found(),
            Self::String {
                status,
                headers: resp_headers,
                body: resp_body,
            } => MasqueradeResponse {
                status: *status,
                headers: resp_headers.clone(),
                body: resp_body.clone(),
            },
            Self::File { root } => serve_static_file(root, method, uri.path()).await,
            Self::Proxy {
                target,
                rewrite_host,
                x_forwarded,
                tls_config,
                tls_server_name,
                require_tls13,
            } => {
                let req = ProxyHttpRequest {
                    method,
                    uri,
                    headers,
                    body,
                    peer_addr,
                };
                proxy_upstream_request(
                    target,
                    *rewrite_host,
                    *x_forwarded,
                    tls_config.as_ref(),
                    tls_server_name.as_deref(),
                    *require_tls13,
                    &req,
                    network,
                )
                .await
                .unwrap_or_else(|_| MasqueradeResponse::bad_gateway())
            }
        }
    }
}

async fn serve_static_file(root: &Path, method: &Method, req_path: &str) -> MasqueradeResponse {
    if *method != Method::GET && *method != Method::HEAD {
        return MasqueradeResponse {
            status: StatusCode::METHOD_NOT_ALLOWED,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"405 method not allowed\n"),
        };
    }
    let rel = sanitize_static_path(req_path);
    let Some(rel_path) = rel else {
        return MasqueradeResponse::not_found();
    };
    let candidate = root.join(&rel_path);
    let Ok(Some((resolved_path, bytes))) =
        tokio::task::spawn_blocking(move || -> Option<(PathBuf, Vec<u8>)> {
            let path = if std::fs::metadata(&candidate).is_ok_and(|meta| meta.is_dir()) {
                candidate.join("index.html")
            } else {
                candidate
            };
            if !std::fs::metadata(&path).ok()?.is_file() {
                return None;
            }
            let bytes = std::fs::read(&path).ok()?;
            Some((path, bytes))
        })
        .await
    else {
        return MasqueradeResponse::not_found();
    };
    let mut resp_headers = HeaderMap::new();
    let mime = guess_mime(&resolved_path);
    resp_headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(mime),
    );
    MasqueradeResponse {
        status: StatusCode::OK,
        headers: resp_headers,
        body: if *method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(bytes)
        },
    }
}

fn sanitize_static_path(req_path: &str) -> Option<PathBuf> {
    let clean = req_path.split('?').next().unwrap_or("/");
    if clean.contains('\0') || clean.contains('\\') {
        return None;
    }
    let trimmed = clean.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::from("index.html"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        out.push("index.html");
    }
    Some(out)
}

fn guess_mime(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "application/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else {
        "application/octet-stream"
    }
}

fn origin_host_header(origin: &RemoteOrigin) -> String {
    let bracketed = if origin.host.contains(':') {
        format!("[{}]", origin.host)
    } else {
        origin.host.to_string()
    };
    let default_port = if origin.https { 443 } else { 80 };
    if origin.port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{}", origin.port)
    }
}

fn is_hop_by_hop_or_forbidden_req_header(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "host"
            | "content-length"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
    )
}

struct ProxyHttpRequest<'a> {
    method: &'a Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    body: &'a [u8],
    peer_addr: SocketAddr,
}

async fn dial_upstream_tcp(
    origin: &RemoteOrigin,
    network: Option<(&PlatformNetwork, &ServerResolutionBackend)>,
) -> io::Result<(TcpStream, Option<crate::PathLease>)> {
    let Some((platform, resolver)) = network else {
        return Ok((
            TcpStream::connect((origin.host.as_ref(), origin.port)).await?,
            None,
        ));
    };
    let deadline = Instant::now() + PROXY_TIMEOUT;
    let cancel = CancellationToken::new();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = origin.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip.to_canonical(), origin.port)]
    } else {
        let domain = DomainName::from_hostname(origin.host.as_ref()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy target host")
        })?;
        let res_c = resolver.clone();
        let cancel_c = cancel.clone();
        let ips = tokio::task::spawn_blocking(move || {
            res_c.lookup_with_context(&domain, ResolveQuery::BOTH, deadline, &cancel_c)
        })
        .await
        .map_err(|e| io::Error::other(format!("masquerade DNS join failed: {e}")))?
        .map_err(|e| io::Error::other(format!("masquerade DNS lookup failed: {e}")))?;
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, origin.port))
            .collect()
    };
    let mut connected = None;
    let mut last_err = None;
    for addr in addrs {
        let _permit = match platform.reserve_outbound_socket() {
            Ok(permit) => permit,
            Err(err) => {
                last_err = Some(io::Error::other(err.to_string()));
                continue;
            }
        };
        match platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                addr,
                None,
                deadline,
                || {
                    if cancel.is_cancelled() {
                        Err(weneed_platform_net::platform_network::PlatformNetworkError::Cancelled)
                    } else if Instant::now() >= deadline {
                        Err(weneed_platform_net::platform_network::PlatformNetworkError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
                cancel.cancelled(),
                None,
            )
            .await
        {
            Ok((stream, lease)) => {
                connected = Some((stream, Some(lease)));
                break;
            }
            Err(err) => {
                last_err = Some(io::Error::other(err.to_string()));
            }
        }
    }
    connected.ok_or_else(|| {
        last_err
            .unwrap_or_else(|| io::Error::other("masquerade upstream resolved no reachable IP"))
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "HTTPS masquerade reverse-proxy helper forwards target, rewrite/X-Forwarded flags, TLS config, SNI override, version floor, request, and optional platform network"
)]
async fn proxy_upstream_request(
    target: &Hysteria2MasqueradeProxyTarget,
    rewrite_host: bool,
    x_forwarded: bool,
    tls_config: Option<&Arc<ClientConfig>>,
    tls_server_name: Option<&str>,
    require_tls13: bool,
    req: &ProxyHttpRequest<'_>,
    network: Option<(&PlatformNetwork, &ServerResolutionBackend)>,
) -> io::Result<MasqueradeResponse> {
    tokio::time::timeout(PROXY_TIMEOUT, async {
        match target {
            Hysteria2MasqueradeProxyTarget::Url { origin, .. } => {
                let (tcp, _lease) = dial_upstream_tcp(origin, network).await?;
                let host_hdr = if rewrite_host {
                    origin_host_header(origin)
                } else {
                    extract_original_host(req.uri, req.headers)
                        .unwrap_or_else(|| origin_host_header(origin))
                };
                if let Some(cfg) = tls_config {
                    let sni_host = tls_server_name
                        .filter(|s| !s.is_empty())
                        .unwrap_or(origin.host.as_ref());
                    let sni = ServerName::try_from(sni_host.to_owned()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy TLS host")
                    })?;
                    let conn = rustls::ClientConnection::new(Arc::clone(cfg), sni)
                        .map_err(|e| io::Error::other(format!("proxy TLS init: {e}")))?;
                    let mut tls_stream =
                        RustlsAsyncStream::new(tcp, conn).with_client_config_ktls(cfg);
                    tls_stream.complete_client_handshake().await?;
                    if require_tls13
                        && tls_stream.negotiated_protocol_version()
                            != Some(rustls::ProtocolVersion::TLSv1_3)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "masquerade proxy TLS version below required TLS 1.3",
                        ));
                    }
                    if !matches!(tls_stream.negotiated_alpn(), None | Some(b"http/1.1")) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "masquerade proxy negotiated unsupported ALPN for HTTP/1.1 upstream",
                        ));
                    }
                    exchange_http1(&mut tls_stream, req, &host_hdr, x_forwarded).await
                } else {
                    let mut tcp = tcp;
                    exchange_http1(&mut tcp, req, &host_hdr, x_forwarded).await
                }
            }
            #[cfg(unix)]
            Hysteria2MasqueradeProxyTarget::Unix { path } => {
                let mut unix = weneed_platform_net::listener_socket::connect_unix_stream(path.as_ref()).await?;
                let host_hdr = if rewrite_host {
                    "localhost".to_owned()
                } else {
                    extract_original_host(req.uri, req.headers)
                        .unwrap_or_else(|| "localhost".to_owned())
                };
                exchange_http1(&mut unix, req, &host_hdr, x_forwarded).await
            }
            #[cfg(not(unix))]
            Hysteria2MasqueradeProxyTarget::Unix { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix socket masquerade proxy requires unix platform",
            )),
        }
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

fn extract_original_host(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = uri.authority() {
        return Some(auth.as_str().to_owned());
    }
    headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &ProxyHttpRequest<'_>,
    host_hdr: &str,
    x_forwarded: bool,
) -> io::Result<MasqueradeResponse> {
    let path_q = req.uri.path_and_query().map_or("/", |pq| pq.as_str());
    let mut wire = format!(
        "{} {path_q} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n",
        req.method
    );
    if !req.body.is_empty() || matches!(*req.method, Method::POST | Method::PUT | Method::PATCH) {
        use std::fmt::Write as _;
        let _ = write!(wire, "Content-Length: {}\r\n", req.body.len());
    }
    for (name, value) in req.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with(':') || is_hop_by_hop_or_forbidden_req_header(&lower) {
            continue;
        }
        if let Ok(v) = value.to_str()
            && !v.contains('\r')
            && !v.contains('\n')
        {
            wire.push_str(name.as_str());
            wire.push_str(": ");
            wire.push_str(v);
            wire.push_str("\r\n");
        }
    }
    if x_forwarded {
        use std::fmt::Write as _;
        let ip = req.peer_addr.ip();
        let orig_host = extract_original_host(req.uri, req.headers)
            .unwrap_or_else(|| host_hdr.to_owned());
        let _ = writeln!(
            wire,
            "X-Forwarded-For: {ip}\r\nX-Forwarded-Host: {orig_host}\r\nX-Forwarded-Proto: https\r"
        );
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).await?;
    if !req.body.is_empty() {
        stream.write_all(req.body).await?;
    }
    stream.flush().await?;

    read_http1_response(stream, *req.method == Method::HEAD).await
}

async fn read_http1_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    head_method: bool,
) -> io::Result<MasqueradeResponse> {
    let mut raw = Vec::with_capacity(4096);
    let mut head_end = None;
    while raw.len() < MAX_PROXY_HEAD_BYTES {
        let mut buf = [0u8; 2048];
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            raw.extend_from_slice(chunk);
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = Some(pos + 4);
            break;
        }
    }
    let Some(split) = head_end else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed upstream HTTP response header",
        ));
    };
    let head_bytes = raw
        .get(..split.saturating_sub(4))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP head range"))?;
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 upstream HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(|c| StatusCode::from_u16(c).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;

    let skip_headers: HashSet<&'static str> = [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ]
    .into_iter()
    .collect();
    let mut resp_headers = HeaderMap::new();
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let trimmed_k = k.trim();
            let lower_k = trimmed_k.to_ascii_lowercase();
            let trimmed_v = v.trim();
            if lower_k == "content-length"
                && let Ok(parsed) = trimmed_v.parse::<usize>()
            {
                content_len = Some(parsed.min(MAX_PROXY_BODY_BYTES));
            }
            if lower_k == "transfer-encoding" && trimmed_v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            if skip_headers.contains(lower_k.as_str()) {
                continue;
            }
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(trimmed_k.as_bytes()),
                HeaderValue::from_str(trimmed_v),
            ) {
                resp_headers.append(hname, hval);
            }
        }
    }

    if head_method || matches!(status_code.as_u16(), 100..=199 | 204 | 304) {
        return Ok(MasqueradeResponse {
            status: status_code,
            headers: resp_headers,
            body: Bytes::new(),
        });
    }

    let initial = raw.get(split..).unwrap_or(&[]);
    let body = read_http1_body(reader, initial, chunked, content_len).await?;

    Ok(MasqueradeResponse {
        status: status_code,
        headers: resp_headers,
        body: Bytes::from(body),
    })
}

async fn read_http1_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    initial: &[u8],
    chunked: bool,
    content_len: Option<usize>,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    if chunked {
        let mut combined = initial.to_vec();
        while combined.len() < MAX_PROXY_BODY_BYTES {
            let mut tmp = [0u8; 4096];
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = tmp.get(..n) {
                combined.extend_from_slice(chunk);
            }
        }
        decode_chunked(&combined, &mut body)?;
    } else if let Some(expected) = content_len {
        let take_initial = initial.len().min(expected);
        if let Some(head) = initial.get(..take_initial) {
            body.extend_from_slice(head);
        }
        while body.len() < expected {
            let mut tmp = [0u8; 4096];
            let need = (expected - body.len()).min(tmp.len());
            let Some(dst) = tmp.get_mut(..need) else {
                break;
            };
            let n = reader.read(dst).await?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = tmp.get(..n) {
                body.extend_from_slice(chunk);
            }
        }
    } else {
        if let Some(head) = initial.get(..initial.len().min(MAX_PROXY_BODY_BYTES)) {
            body.extend_from_slice(head);
        }
        while body.len() < MAX_PROXY_BODY_BYTES {
            let mut tmp = [0u8; 4096];
            let need = (MAX_PROXY_BODY_BYTES - body.len()).min(tmp.len());
            let Some(dst) = tmp.get_mut(..need) else {
                break;
            };
            let n = reader.read(dst).await?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = tmp.get(..n) {
                body.extend_from_slice(chunk);
            }
        }
    }
    Ok(body)
}

fn decode_chunked(mut input: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    while !input.is_empty() {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let Some((size_bytes, after_size)) = input.split_at_checked(crlf) else {
            break;
        };
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk length"))?;
        let Some(rest) = after_size.get(2..) else {
            break;
        };
        input = rest;
        if chunk_len == 0 {
            break;
        }
        let Some((chunk_body, tail)) = input.split_at_checked(chunk_len) else {
            break;
        };
        let allowed = (MAX_PROXY_BODY_BYTES.saturating_sub(out.len())).min(chunk_len);
        if let Some(slice) = chunk_body.get(..allowed) {
            out.extend_from_slice(slice);
        }
        input = tail.strip_prefix(b"\r\n").unwrap_or(tail);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::net::TcpListener;
    use weneed_config_adapter::{InboundProtocolPlan, parse_native_config_json};

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        use base64ct::{Base64, Encoding as _};
        use std::fmt::Write as _;

        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
            out.push('\n');
        }
        let _ = writeln!(out, "-----END {label}-----");
        out
    }

    fn make_self_signed(dns_san: &str) -> (String, String, Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec![dns_san.to_owned()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let cert_pem = der_to_pem("CERTIFICATE", &cert_der);
        let key_pem = der_to_pem("PRIVATE KEY", &key_der);
        (cert_pem, key_pem, cert_der, key_der)
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end masquerade HTTPS reverse-proxy TLS SNI + verification test drives both positive and mismatch cases"
    )]
    async fn masquerade_https_proxy_honors_tls_server_name_for_sni_and_verification() {
        let (cert_pem, key_pem, cert_der, key_der) = make_self_signed("masq-origin.example");
        let build_server_cfg = || {
            let certs = vec![rustls::pki_types::CertificateDer::from(cert_der.clone())];
            let key = PrivateKeyDer::try_from(key_der.clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut s = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
            s.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(s)
        };
        let server_cfg = build_server_cfg();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (sni_tx, sni_rx) = tokio::sync::oneshot::channel::<Option<String>>();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = RustlsAsyncStream::new(tcp, conn);
            tls.complete_server_handshake().await.unwrap();
            let observed_sni = tls.requested_server_name().map(str::to_owned);
            let _ = sni_tx.send(observed_sni);
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
                .await;
            let _ = tls.flush().await;
        });

        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14451},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "masquerade": {
                        "type": "proxy",
                        "settings": {
                            "url": format!("https://127.0.0.1:{}", addr.port()),
                            "tls": {
                                "serverName": "masq-origin.example",
                                "trust": {"caCerts": [cert_pem]}
                            }
                        }
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let InboundProtocolPlan::Hysteria2(hy2) = parsed.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };
        let prepared = PreparedMasquerade::from_plan(hy2.masquerade()).unwrap();
        let resp = prepared
            .respond(
                &Method::GET,
                &Uri::from_static("/hello"),
                &HeaderMap::new(),
                &[],
                "127.0.0.1:50000".parse().unwrap(),
                None,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body.as_ref(), b"pong");
        assert_eq!(sni_rx.await.unwrap().as_deref(), Some("masq-origin.example"));
        server_task.await.unwrap();

        // Negative: mismatched serverName fails cert verification and returns 502 Bad Gateway.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server_cfg2 = build_server_cfg();
        let srv2 = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener2.accept().await {
                let conn = rustls::ServerConnection::new(server_cfg2).unwrap();
                let mut tls = RustlsAsyncStream::new(tcp, conn);
                let _ = tls.complete_server_handshake().await;
            }
        });
        let cfg_bad = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14452},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "masquerade": {
                        "type": "proxy",
                        "settings": {
                            "url": format!("https://127.0.0.1:{}", addr2.port()),
                            "tls": {
                                "serverName": "wrong.example",
                                "trust": {"caCerts": [cert_pem]}
                            }
                        }
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed_bad = parse_native_config_json(&cfg_bad.to_string()).unwrap();
        let InboundProtocolPlan::Hysteria2(hy2_bad) = parsed_bad.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };
        let prepared_bad = PreparedMasquerade::from_plan(hy2_bad.masquerade()).unwrap();
        let resp_bad = prepared_bad
            .respond(
                &Method::GET,
                &Uri::from_static("/hello"),
                &HeaderMap::new(),
                &[],
                "127.0.0.1:50000".parse().unwrap(),
                None,
            )
            .await;
        assert_eq!(resp_bad.status, StatusCode::BAD_GATEWAY);
        let _ = srv2.await;
    }

    fn build_test_tls_server_cfg(
        cert_der: &[u8],
        key_der: &[u8],
        alpn: Vec<Vec<u8>>,
    ) -> Arc<rustls::ServerConfig> {
        let certs = vec![rustls::pki_types::CertificateDer::from(cert_der.to_vec())];
        let key = PrivateKeyDer::try_from(key_der.to_vec()).expect("server key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    }

    fn prepare_test_masquerade_proxy(
        port: u16,
        upstream_port: u16,
        cert_pem: &str,
        key_pem: &str,
        alpn: &serde_json::Value,
    ) -> PreparedMasquerade {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "masquerade": {
                        "type": "proxy",
                        "settings": {
                            "url": format!("https://127.0.0.1:{upstream_port}"),
                            "tls": {
                                "serverName": "masq-alpn.example",
                                "alpn": alpn,
                                "trust": {"caCerts": [cert_pem]}
                            }
                        }
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).expect("valid masquerade config");
        let InboundProtocolPlan::Hysteria2(hy2) = parsed.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };
        PreparedMasquerade::from_plan(hy2.masquerade()).expect("prepare masquerade")
    }

    #[tokio::test]
    async fn masquerade_https_proxy_rejects_non_http1_negotiated_alpn() {
        let (cert_pem, key_pem, cert_der, key_der) = make_self_signed("masq-alpn.example");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2");
        let addr = listener.local_addr().expect("h2 addr");
        let server_cfg = build_test_tls_server_cfg(&cert_der, &key_der, vec![b"h2".to_vec()]);
        let (read_tx, read_rx) = tokio::sync::oneshot::channel::<usize>();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept h2");
            let conn = rustls::ServerConnection::new(server_cfg).expect("h2 server conn");
            let mut tls = RustlsAsyncStream::new(tcp, conn);
            tls.complete_server_handshake().await.expect("h2 handshake");
            assert_eq!(tls.negotiated_server_alpn(), Some(b"h2".as_slice()));
            let mut buf = [0u8; 64];
            let bytes_read = tls.read(&mut buf).await.unwrap_or(0);
            let _ = read_tx.send(bytes_read);
        });

        let prepared = prepare_test_masquerade_proxy(
            14453,
            addr.port(),
            &cert_pem,
            &key_pem,
            &serde_json::json!(["http/1.1", "h2"]),
        );
        let resp = prepared
            .respond(
                &Method::GET,
                &Uri::from_static("/hello"),
                &HeaderMap::new(),
                &[],
                "127.0.0.1:50000".parse().expect("peer addr"),
                None,
            )
            .await;
        assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            read_rx.await.expect("h2 read count"),
            0,
            "HTTP/1.1 bytes must not be written after negotiating h2"
        );
        server_task.await.expect("h2 server exit");
    }

    #[tokio::test]
    async fn masquerade_https_proxy_allows_explicit_empty_alpn() {
        let (cert_pem, key_pem, cert_der, key_der) = make_self_signed("masq-alpn.example");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind empty");
        let addr = listener.local_addr().expect("empty addr");
        let server_cfg = build_test_tls_server_cfg(&cert_der, &key_der, vec![b"http/1.1".to_vec()]);
        let (alpn_tx, alpn_rx) = tokio::sync::oneshot::channel::<Option<Vec<u8>>>();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept empty");
            let conn = rustls::ServerConnection::new(server_cfg).expect("empty server conn");
            let mut tls = RustlsAsyncStream::new(tcp, conn);
            tls.complete_server_handshake()
                .await
                .expect("empty handshake");
            let _ = alpn_tx.send(tls.negotiated_server_alpn().map(<[u8]>::to_vec));
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = tls.flush().await;
        });

        let prepared = prepare_test_masquerade_proxy(
            14454,
            addr.port(),
            &cert_pem,
            &key_pem,
            &serde_json::json!([]),
        );
        let resp = prepared
            .respond(
                &Method::GET,
                &Uri::from_static("/hello"),
                &HeaderMap::new(),
                &[],
                "127.0.0.1:50000".parse().expect("peer addr"),
                None,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body.as_ref(), b"ok");
        assert_eq!(alpn_rx.await.expect("observed alpn"), None);
        server_task.await.expect("empty server exit");
    }
}
