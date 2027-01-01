// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria Realm coordinator HTTP/1.1, H2, HTTPS, and SSE client.
//!
//! Supports `http://` and `https://` (`h2` + `http/1.1` ALPN via `build_remote_tls_client_config`),
//! dialing either directly via `PlatformNetwork` (+ `domainResolver`) or through
//! `realm.detour` (`NativeTcpDispatcher::dispatch_outbound_index` + `serve_ready_split_io`),
//! plus streaming SSE `GET /v1/{id}/events` with full H1 chunked-transfer decoding.

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use weneed_config_adapter::{NativeHysteria2RealmPlan, RemoteOrigin};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsResolverId, DomainName, Host, Network, ResolveQuery,
};

use weneed_platform_net::connection_budget::ConnectionPermit;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeTcpDispatcher};
use crate::hooks::NullMuxObserver;
use crate::plain_tcp::connect_plain_tcp;
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::tls_bridge::{RemoteTlsClientOptions, build_remote_tls_client_config};
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_handshake::SocksReplyVersion;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
use crate::vless_raw_state::RawSessionFacts;
use crate::ws_resolution::ResolutionBlockingBridge;
use crate::{PathLease, PlatformNetwork, PlatformNetworkPurpose};

const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct RealmRegisterResponse {
    pub session_id: String,
    pub ttl: u64,
}

#[derive(Clone, Debug)]
pub struct RealmHeartbeatResponse {
    pub ttl: u64,
}

#[derive(Clone, Debug)]
pub struct RealmPunchPayload {
    pub addresses: Vec<String>,
    pub nonce: String,
    pub obfs: String,
}

impl RealmRegisterResponse {
    fn from_json_slice(bytes: &[u8]) -> io::Result<Self> {
        let val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad register JSON: {e}")))?;
        let obj = val
            .as_object()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "register JSON not an object"))?;
        Ok(Self {
            session_id: parse_string_field(obj, "session_id")?,
            ttl: parse_u64_field(obj, "ttl")?,
        })
    }
}

impl RealmHeartbeatResponse {
    fn from_json_slice(bytes: &[u8]) -> io::Result<Self> {
        let val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad heartbeat JSON: {e}")))?;
        let obj = val
            .as_object()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "heartbeat JSON not an object"))?;
        Ok(Self {
            ttl: parse_u64_field(obj, "ttl")?,
        })
    }
}

impl RealmPunchPayload {
    /// Parses a punch rendezvous payload from JSON bytes.
    ///
    /// # Errors
    /// Returns an error if the JSON payload is malformed or missing required fields.
    pub fn from_json_slice(bytes: &[u8]) -> io::Result<Self> {
        let val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad connect JSON: {e}")))?;
        let obj = val
            .as_object()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "connect JSON not an object"))?;
        Ok(Self {
            addresses: parse_string_array_field(obj, "addresses")?,
            nonce: parse_string_field(obj, "nonce")?,
            obfs: parse_string_field(obj, "obfs")?,
        })
    }

    fn to_json_vec(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!({
            "addresses": &self.addresses,
            "nonce": &self.nonce,
            "obfs": &self.obfs,
        }))
        .map_err(io::Error::other)
    }
}

fn parse_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> io::Result<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing string field {key}")))
}

fn parse_u64_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> io::Result<u64> {
    obj.get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing u64 field {key}")))
}

fn parse_string_array_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> io::Result<Vec<String>> {
    let arr = obj
        .get(key)
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("missing array field {key}")))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("non-string entry in {key}")))
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct RealmSseEvent {
    pub event: String,
    pub data: String,
}

pub struct DetourPumpGuard {
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl Drop for DetourPumpGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub enum RealmPlainStream {
    Direct {
        io: TcpStream,
        _lease: PathLease,
        _res: Option<ConnectionPermit>,
    },
    Detour {
        io: DuplexStream,
        _guard: DetourPumpGuard,
    },
}

impl AsyncRead for RealmPlainStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { io, .. } => Pin::new(io).poll_read(cx, buf),
            Self::Detour { io, .. } => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RealmPlainStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct { io, .. } => Pin::new(io).poll_write(cx, buf),
            Self::Detour { io, .. } => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { io, .. } => Pin::new(io).poll_flush(cx),
            Self::Detour { io, .. } => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { io, .. } => Pin::new(io).poll_shutdown(cx),
            Self::Detour { io, .. } => Pin::new(io).poll_shutdown(cx),
        }
    }
}

pub enum RealmTransportIo {
    Plain(RealmPlainStream),
    Tls(Box<RustlsAsyncStream<rustls::ClientConnection, RealmPlainStream>>),
}

impl RealmTransportIo {
    fn is_h2(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Tls(tls) => tls.negotiated_alpn() == Some(b"h2".as_slice()),
        }
    }
}

impl AsyncRead for RealmTransportIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RealmTransportIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub enum RealmSseStream {
    H1 {
        io: RealmTransportIo,
        prebuf: Vec<u8>,
        chunked: bool,
        finished: bool,
    },
    H2 {
        body: h2::RecvStream,
        buf: Vec<u8>,
        finished: bool,
        _sender: h2::client::SendRequest<Bytes>,
        _driver: AbortOnDrop,
    },
}

pub struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RealmSseStream {
    /// Reads the next SSE event from the stream, or `Ok(None)` on EOF or cancellation.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the underlying HTTP/SSE stream fails.
    pub async fn next_event(
        &mut self,
        cancel: &CancellationToken,
    ) -> io::Result<Option<RealmSseEvent>> {
        loop {
            if cancel.is_cancelled() {
                return Ok(None);
            }
            if let Some(ev) = self.try_extract_event() {
                return Ok(Some(ev));
            }
            if !self.read_more(cancel).await? {
                return Ok(self.try_extract_event());
            }
        }
    }

    fn buf_mut(&mut self) -> (&mut Vec<u8>, bool) {
        match self {
            Self::H1 {
                prebuf, finished, ..
            } => (prebuf, *finished),
            Self::H2 { buf, finished, .. } => (buf, *finished),
        }
    }

    fn try_extract_event(&mut self) -> Option<RealmSseEvent> {
        let (buf, _) = self.buf_mut();
        // Find blank line separator: "\n\n" or "\r\n\r\n" or mixed.
        let mut idx = 0usize;
        let mut frame_end: Option<(usize, usize)> = None;
        while let Some(tail) = buf.get(idx..) {
            let Some(rel_nl) = tail.iter().position(|&b| b == b'\n') else {
                break;
            };
            let Some(raw_line) = tail.get(..rel_nl) else {
                break;
            };
            let line_end = idx + rel_nl;
            let line_start = idx;
            if strip_cr(raw_line).is_empty() {
                frame_end = Some((line_start, line_end + 1));
                break;
            }
            idx = line_end + 1;
        }
        let (_, consume_to) = frame_end?;
        let raw_frame: Vec<u8> = buf.drain(..consume_to).collect();
        let text = String::from_utf8_lossy(&raw_frame);
        let mut event_name = String::new();
        let mut data_lines = Vec::new();
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("event:") {
                rest.trim().clone_into(&mut event_name);
            } else if let Some(rest) = line.strip_prefix("data:") {
                let d = rest.strip_prefix(' ').unwrap_or(rest);
                data_lines.push(d.to_owned());
            }
        }
        if data_lines.is_empty() && event_name.is_empty() {
            return None;
        }
        Some(RealmSseEvent {
            event: event_name,
            data: data_lines.join("\n"),
        })
    }

    async fn read_more(&mut self, cancel: &CancellationToken) -> io::Result<bool> {
        match self {
            Self::H2 {
                body,
                buf,
                finished,
                ..
            } => {
                if *finished {
                    return Ok(false);
                }
                let next = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Ok(false),
                    res = body.data() => res,
                };
                match next {
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        buf.extend_from_slice(&chunk);
                        let _ = body.flow_control().release_capacity(len);
                        Ok(true)
                    }
                    Some(Err(err)) => Err(io::Error::other(format!("H2 SSE error: {err}"))),
                    None => {
                        *finished = true;
                        Ok(false)
                    }
                }
            }
            Self::H1 {
                io,
                prebuf,
                chunked,
                finished,
                ..
            } => {
                if *finished {
                    return Ok(false);
                }
                if !*chunked {
                    let mut tmp = [0u8; 4096];
                    let n = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Ok(false),
                        res = io.read(&mut tmp) => res?,
                    };
                    if n == 0 {
                        *finished = true;
                        return Ok(false);
                    }
                    let slice = tmp.get(..n).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "SSE read exceeded buffer")
                    })?;
                    prebuf.extend_from_slice(slice);
                    return Ok(true);
                }
                // Chunked H1 SSE: decode next chunk into `prebuf`.
                read_one_h1_chunk_sse(io, prebuf, cancel, finished).await
            }
        }
    }
}

async fn read_one_h1_chunk_sse(
    io: &mut RealmTransportIo,
    decoded_out: &mut Vec<u8>,
    cancel: &CancellationToken,
    finished: &mut bool,
) -> io::Result<bool> {
    // Use chunk_remaining tracked locally or simple chunk line reader per chunk:
    // Actually H1 chunked frames carry explicit `<hex>\r\n<bytes>\r\n`; keep raw tail not feasible
    // when decoded_out holds SSE lines cleanly if we pass a raw reader buffer inside H1!
    // Wait: decoded_out could have been pre-populated with raw chunked bytes from initial read!
    // So convert raw chunked bytes ALREADY in `decoded_out`? Wait: handle that right at SSE open!
    let line = read_line_crlf_from_io(io, cancel).await?;
    let Some(line) = line else {
        *finished = true;
        return Ok(false);
    };
    let size_str = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_str, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SSE chunk size"))?;
    if size == 0 {
        *finished = true;
        return Ok(false);
    }
    let start = decoded_out.len();
    let end = start
        .checked_add(size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SSE chunk size overflow"))?;
    decoded_out.resize(end, 0);
    let dst = decoded_out.get_mut(start..end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "SSE chunk buffer range invalid")
    })?;
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(false),
        res = io.read_exact(dst) => { res?; }
    }
    let mut crlf = [0u8; 2];
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(false),
        res = io.read_exact(&mut crlf) => { res?; }
    }
    Ok(true)
}

async fn read_line_crlf_from_io(
    io: &mut RealmTransportIo,
    cancel: &CancellationToken,
) -> io::Result<Option<String>> {
    let mut line = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            res = io.read(&mut b) => res?,
        };
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len().saturating_sub(2));
            break;
        }
        if line.len() > 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk line too long"));
        }
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

struct PooledH2 {
    sender: h2::client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

impl Drop for PooledH2 {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub struct RealmHttpClient {
    plan: NativeHysteria2RealmPlan,
    platform: PlatformNetwork,
    resolution_backend: Option<ServerResolutionBackend>,
    selector: Arc<dyn AddressSelector>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    dispatcher: Option<Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>>,
    h2_pool: AsyncMutex<Option<PooledH2>>,
}

impl RealmHttpClient {
    /// Creates a new Realm coordinator HTTP/SSE client.
    ///
    /// # Errors
    /// Returns an error if the configured HTTPS TLS client settings are invalid.
    pub fn new(
        plan: NativeHysteria2RealmPlan,
        platform: PlatformNetwork,
        resolution_backend: Option<ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
        dispatcher: Option<Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>>,
    ) -> Result<Self, &'static str> {
        let tls_config = if plan.server_origin().https {
            Some(
                build_remote_tls_client_config(
                    plan.tls(),
                    &RemoteTlsClientOptions {
                        is_initial_origin: true,
                        force_tls13: false,
                        default_alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                        disable_sni: false,
                        apply_http1_browser_profile: false,
                    },
                )
                .map_err(|_| "hysteria2.settings.realm TLS configuration failed")?,
            )
        } else {
            None
        };
        Ok(Self {
            plan,
            platform,
            resolution_backend,
            selector,
            tls_config,
            dispatcher,
            h2_pool: AsyncMutex::new(None),
        })
    }

    /// Registers a realm session with the coordinator.
    ///
    /// # Errors
    /// Returns an error if request serialization, transport I/O, HTTP status, or JSON decoding fails.
    pub async fn register(
        &self,
        realm_id: &str,
        addresses: &[String],
        cancel: &CancellationToken,
    ) -> io::Result<RealmRegisterResponse> {
        let path = self.api_path(realm_id, "");
        let body = serde_json::to_vec(&serde_json::json!({ "addresses": addresses }))
            .map_err(io::Error::other)?;
        let (status, resp_bytes) = self
            .json_call(Method::POST, &path, self.plan.token(), &body, cancel)
            .await?;
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "realm POST {path} returned HTTP {}",
                status.as_u16()
            )));
        }
        RealmRegisterResponse::from_json_slice(&resp_bytes)
    }

    /// Sends a heartbeat (and optional refreshed addresses) for an active realm session.
    ///
    /// # Errors
    /// Returns an error if request serialization, transport I/O, HTTP status, or JSON decoding fails.
    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        addresses: Option<&[String]>,
        cancel: &CancellationToken,
    ) -> io::Result<RealmHeartbeatResponse> {
        let path = self.api_path(realm_id, "/heartbeat");
        let body = match addresses {
            Some(addrs) => {
                serde_json::to_vec(&serde_json::json!({ "addresses": addrs })).map_err(io::Error::other)?
            }
            None => Vec::new(),
        };
        let (status, resp_bytes) = self
            .json_call(Method::POST, &path, session_id, &body, cancel)
            .await?;
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "realm heartbeat HTTP {}",
                status.as_u16()
            )));
        }
        RealmHeartbeatResponse::from_json_slice(&resp_bytes)
    }

    /// Deregisters an active realm session on the coordinator.
    ///
    /// # Errors
    /// Returns an error if transport I/O fails or the coordinator returns an unexpected HTTP status.
    pub async fn deregister(
        &self,
        realm_id: &str,
        session_id: &str,
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        let path = self.api_path(realm_id, "");
        let (status, _) = self
            .json_call(Method::DELETE, &path, session_id, &[], cancel)
            .await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "realm DELETE {path} HTTP {}",
                status.as_u16()
            )))
        }
    }

    /// Initiates a hole-punch rendezvous request with the coordinator.
    ///
    /// # Errors
    /// Returns an error if request serialization, transport I/O, HTTP status, or JSON decoding fails.
    pub async fn connect_rendezvous(
        &self,
        realm_id: &str,
        payload: &RealmPunchPayload,
        cancel: &CancellationToken,
    ) -> io::Result<RealmPunchPayload> {
        let path = self.api_path(realm_id, "/connect");
        let body = payload.to_json_vec()?;
        let (status, resp_bytes) = self
            .json_call(Method::POST, &path, self.plan.token(), &body, cancel)
            .await?;
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "realm POST {path} HTTP {}",
                status.as_u16()
            )));
        }
        RealmPunchPayload::from_json_slice(&resp_bytes)
    }

    /// Replies to a coordinator punch event with refreshed server candidate addresses.
    ///
    /// # Errors
    /// Returns an error if request serialization, transport I/O, or HTTP status indicates failure.
    pub async fn connect_reply(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: &[String],
        cancel: &CancellationToken,
    ) -> io::Result<()> {
        let path = self.api_path(realm_id, &format!("/connects/{nonce}"));
        let body = serde_json::to_vec(&serde_json::json!({ "addresses": addresses }))
            .map_err(io::Error::other)?;
        let (status, _) = self
            .json_call(Method::POST, &path, session_id, &body, cancel)
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "realm POST {path} HTTP {}",
                status.as_u16()
            )))
        }
    }

    /// Opens the server-sent events stream for a registered realm session.
    ///
    /// # Errors
    /// Returns an error if connecting, handshaking, or starting the SSE response stream fails.
    pub async fn open_events_sse(
        &self,
        realm_id: &str,
        session_id: &str,
        cancel: &CancellationToken,
    ) -> io::Result<RealmSseStream> {
        let path = self.api_path(realm_id, "/events");
        let deadline = Instant::now() + DEFAULT_HTTP_TIMEOUT;
        let mut io = self.dial_transport(deadline, cancel).await?;
        if io.is_h2() {
            let (mut sender, conn) = h2::client::handshake(io)
                .await
                .map_err(|e| io::Error::other(format!("H2 SSE handshake error: {e}")))?;
            let driver = AbortOnDrop(tokio::spawn(async move {
                let _ = conn.await;
            }));
            let req = self.build_h2_request(Method::GET, &path, session_id, 0, true)?;
            let (resp_fut, _) = sender
                .send_request(req, true)
                .map_err(|e| io::Error::other(format!("H2 SSE send error: {e}")))?;
            let resp = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                r = resp_fut => r.map_err(|e| io::Error::other(format!("H2 SSE resp error: {e}")))?,
            };
            if !resp.status().is_success() {
                return Err(io::Error::other(format!(
                    "SSE GET {path} HTTP {}",
                    resp.status().as_u16()
                )));
            }
            return Ok(RealmSseStream::H2 {
                body: resp.into_body(),
                buf: Vec::new(),
                finished: false,
                _sender: sender,
                _driver: driver,
            });
        }

        let head = self.format_h1_request("GET", &path, session_id, &[], true);
        io.write_all(head.as_bytes()).await?;
        io.flush().await?;
        let (status, headers, leftover) = read_h1_response_head(&mut io, deadline, cancel).await?;
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "SSE GET {path} HTTP {}",
                status.as_u16()
            )));
        }
        let chunked = headers
            .get(http::header::TRANSFER_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let decoded_initial = if chunked && !leftover.is_empty() {
            decode_h1_chunked_prefix(leftover, &mut io, cancel).await?
        } else {
            leftover
        };
        Ok(RealmSseStream::H1 {
            io,
            prebuf: decoded_initial,
            chunked,
            finished: false,
        })
    }

    fn api_path(&self, realm_id: &str, suffix: &str) -> String {
        let base = self.plan.base_path().trim_end_matches('/');
        format!("{base}/v1/{realm_id}{suffix}")
    }

    async fn json_call(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: &[u8],
        cancel: &CancellationToken,
    ) -> io::Result<(StatusCode, Vec<u8>)> {
        let deadline = Instant::now() + DEFAULT_HTTP_TIMEOUT;
        // Reuse H2 connection if HTTPS and already established.
        if self.tls_config.is_some()
            && let Some(res) = self.try_pooled_h2(&method, path, bearer, body, deadline, cancel).await?
        {
            return Ok(res);
        }

        let mut io = self.dial_transport(deadline, cancel).await?;
        if io.is_h2() {
            let (sender, conn) = h2::client::handshake(io)
                .await
                .map_err(|e| io::Error::other(format!("H2 client handshake error: {e}")))?;
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut sender_clone = sender.clone();
            {
                let mut pool = self.h2_pool.lock().await;
                *pool = Some(PooledH2 { sender, driver });
            }
            return send_h2_json(
                &mut sender_clone,
                self.build_h2_request(method, path, bearer, body.len(), false)?,
                body,
                deadline,
                cancel,
            )
            .await;
        }

        let head = self.format_h1_request(method.as_str(), path, bearer, body, false);
        io.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            io.write_all(body).await?;
        }
        io.flush().await?;
        read_h1_json_response(&mut io, deadline, cancel).await
    }

    async fn try_pooled_h2(
        &self,
        method: &Method,
        path: &str,
        bearer: &str,
        body: &[u8],
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<Option<(StatusCode, Vec<u8>)>> {
        let maybe_sender = {
            let guard = self.h2_pool.lock().await;
            guard.as_ref().map(|p| p.sender.clone())
        };
        let Some(mut sender) = maybe_sender else {
            return Ok(None);
        };
        if sender.clone().ready().await.is_err() {
            let mut guard = self.h2_pool.lock().await;
            *guard = None;
            return Ok(None);
        }
        let req = self.build_h2_request(method.clone(), path, bearer, body.len(), false)?;
        if let Ok(res) = send_h2_json(&mut sender, req, body, deadline, cancel).await {
            Ok(Some(res))
        } else {
            let mut guard = self.h2_pool.lock().await;
            *guard = None;
            Ok(None)
        }
    }

    fn build_h2_request(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body_len: usize,
        is_sse: bool,
    ) -> io::Result<Request<()>> {
        let origin = self.plan.server_origin();
        let authority = format_authority(origin);
        let uri = format!(
            "{}://{authority}{path}",
            if origin.https { "https" } else { "http" }
        );
        let mut builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header("authorization", format!("Bearer {bearer}"));
        if is_sse {
            builder = builder.header("accept", "text/event-stream");
        } else if body_len > 0 {
            builder = builder.header("content-type", "application/json");
        }
        builder.body(()).map_err(io::Error::other)
    }

    fn format_h1_request(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: &[u8],
        is_sse: bool,
    ) -> String {
        let authority = format_authority(self.plan.server_origin());
        let mut req = String::with_capacity(256);
        let _ = write!(
            req,
            "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {bearer}\r\n"
        );
        if is_sse {
            req.push_str("Accept: text/event-stream\r\nConnection: keep-alive\r\n");
        } else {
            req.push_str("Connection: close\r\n");
            if !body.is_empty() {
                let _ = write!(
                    req,
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    body.len()
                );
            }
        }
        req.push_str("\r\n");
        req
    }

    async fn dial_transport(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<RealmTransportIo> {
        let plain = if let Some(detour_idx) = self.plan.detour_index() {
            self.dial_via_detour(detour_idx, deadline, cancel).await?
        } else {
            self.dial_direct(deadline, cancel).await?
        };
        let Some(tls_cfg) = self.tls_config.as_ref() else {
            return Ok(RealmTransportIo::Plain(plain));
        };
        let origin = self.plan.server_origin();
        let sni_str = self
            .plan
            .tls()
            .and_then(|t| t.server_name.as_deref())
            .unwrap_or(&origin.host);
        let server_name = ServerName::try_from(sni_str.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid realm TLS serverName"))?;
        let conn = rustls::ClientConnection::new(Arc::clone(tls_cfg), server_name)
            .map_err(io::Error::other)?;
        let mut tls_stream =
            RustlsAsyncStream::new(plain, conn).with_client_config_ktls(tls_cfg);
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            res = tls_stream.complete_client_handshake() => res?,
        }
        if self
            .plan
            .tls()
            .is_some_and(|t| t.versions == weneed_config_adapter::TlsVersions::Tls13)
            && tls_stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 required by configuration",
            ));
        }
        Ok(RealmTransportIo::Tls(Box::new(tls_stream)))
    }

    async fn dial_direct(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<RealmPlainStream> {
        let origin = self.plan.server_origin();
        let addr = resolve_origin_addr(
            origin,
            self.resolution_backend.as_ref(),
            &self.selector,
            self.plan.domain_resolver(),
            deadline,
            cancel,
        )
        .await?;
        let facts = RawSessionFacts::new();
        let (io, lease, res) = connect_plain_tcp(
            &self.platform,
            PlatformNetworkPurpose::FreedomTcp,
            addr,
            None,
            deadline,
            None,
            cancel,
            &facts,
        )
        .await
        .map_err(|f| io::Error::other(format!("realm direct connect failed: {f:?}")))?;
        Ok(RealmPlainStream::Direct {
            io,
            _lease: lease,
            _res: res,
        })
    }

    async fn dial_via_detour(
        &self,
        detour_idx: usize,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<RealmPlainStream> {
        let dispatcher = self
            .dispatcher
            .as_ref()
            .ok_or_else(|| io::Error::other("realm detour dispatcher unavailable"))?;
        let registry = dispatcher
            .raw_registry()
            .ok_or_else(|| io::Error::other("realm detour raw registry unavailable"))?;
        let origin = self.plan.server_origin();
        let host = if let Ok(ip) = origin.host.parse::<IpAddr>() {
            Host::Ip(ip)
        } else {
            let domain = DomainName::from_hostname(&origin.host)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid realm origin host"))?;
            Host::Domain(domain)
        };
        let dest = Destination::new(Network::Tcp, host, origin.port);
        let reg_guard = registry.register();
        let outcome = dispatcher
            .dispatch_outbound_index(detour_idx, &dest, Some(reg_guard.id()), deadline, cancel)
            .await
            .map_err(|e| io::Error::other(format!("realm detour dial failed: {e:?}")))?;
        let ready = match outcome {
            NativeDispatch::UploadReady(ready) => ready,
            NativeDispatch::Blocked => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "realm detour blocked target",
                ));
            }
        };
        let (local_end, proxy_end) = tokio::io::duplex(65536);
        let pump_cancel = CancellationToken::new();
        let parent_cancel = cancel.clone();
        let pump_cancel_task = pump_cancel.clone();
        let task = tokio::spawn(async move {
            let _guard = reg_guard;
            let (mut r, mut w) = tokio::io::split(proxy_end);
            let mut report = AsyncRawSocksSessionReport::new_report();
            let observer = NullMuxObserver;
            tokio::select! {
                biased;
                () = parent_cancel.cancelled() => {
                    pump_cancel_task.cancel();
                }
                _ = ready.serve_ready_split_io(
                    &mut r,
                    &mut w,
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    Vec::new(),
                    SocksReplyVersion::V5,
                    true,
                    deadline + Duration::from_secs(3600),
                    Instant::now(),
                    &pump_cancel_task,
                    &observer,
                    &mut report,
                ) => {}
            }
        });
        Ok(RealmPlainStream::Detour {
            io: local_end,
            _guard: DetourPumpGuard {
                cancel: pump_cancel,
                task: Some(task),
            },
        })
    }
}

async fn send_h2_json(
    sender: &mut h2::client::SendRequest<Bytes>,
    req: Request<()>,
    body: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(StatusCode, Vec<u8>)> {
    let end_stream = body.is_empty();
    let (resp_fut, mut send_stream) = sender
        .send_request(req, end_stream)
        .map_err(|e| io::Error::other(format!("H2 request error: {e}")))?;
    if !end_stream {
        send_stream
            .send_data(Bytes::copy_from_slice(body), true)
            .map_err(|e| io::Error::other(format!("H2 send_data error: {e}")))?;
    }
    let resp = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
        r = resp_fut => r.map_err(|e| io::Error::other(format!("H2 response error: {e}")))?,
    };
    let status = resp.status();
    let mut recv = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
        c = recv.data() => c,
    } {
        let chunk = chunk.map_err(|e| io::Error::other(format!("H2 body error: {e}")))?;
        let len = chunk.len();
        if out.len() + len > MAX_JSON_BODY_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "JSON response too large"));
        }
        out.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(len);
    }
    Ok((status, out))
}

async fn resolve_origin_addr(
    origin: &RemoteOrigin,
    backend: Option<&ServerResolutionBackend>,
    selector: &Arc<dyn AddressSelector>,
    resolver_id: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<SocketAddr> {
    if let Ok(ip) = origin.host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, origin.port));
    }
    if let Some(backend) = backend {
        let domain = DomainName::from_hostname(&origin.host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid realm origin host"))?;
        let bridge = ResolutionBlockingBridge::default();
        let backend_c = backend.clone();
        let can_c = cancel.clone();
        let mut ips = bridge
            .run(deadline, cancel, move || {
                backend_c.lookup_with_context_selected(
                    &domain,
                    ResolveQuery::BOTH,
                    resolver_id,
                    deadline,
                    &can_c,
                    None,
                )
            })
            .await
            .map_err(|_| io::Error::other("realm origin DNS resolution failed"))?;
        ips.dedup();
        let ip = ips
            .get(selector.select(&ips))
            .copied()
            .ok_or_else(|| io::Error::other("realm origin DNS returned empty address list"))?;
        return Ok(SocketAddr::new(ip, origin.port));
    }
    let addrs = tokio::net::lookup_host((origin.host.as_ref(), origin.port)).await?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::other("realm origin lookup_host returned no addresses"))
}

fn format_authority(origin: &RemoteOrigin) -> String {
    let default_port = if origin.https { 443 } else { 80 };
    let host = if origin.host.contains(':') && !origin.host.starts_with('[') {
        format!("[{}]", origin.host)
    } else {
        origin.host.to_string()
    };
    if origin.port == default_port {
        host
    } else {
        format!("{host}:{}", origin.port)
    }
}

async fn read_h1_response_head(
    io: &mut RealmTransportIo,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(StatusCode, HeaderMap, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut heads = weneed_transport_core::http1_response::ResponseHeads::new(MAX_HTTP_HEAD_BYTES);
    let final_head = loop {
        if let Some(head) = heads
            .scan(&mut buf)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        {
            break head;
        }
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            res = io.read(&mut chunk) => res?,
        };
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let slice = chunk.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "HTTP header read exceeded buffer")
        })?;
        buf.extend_from_slice(slice);
    };
    let head_end = final_head.boundary;
    let head_bytes = buf.get(..head_end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "truncated HTTP response header")
    })?;
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP response header"))?;
    let lines = head_str.split("\r\n").skip(1);
    let status = StatusCode::from_u16(final_head.status)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "unknown HTTP status code"))?;
    let mut headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) = (
                http::HeaderName::from_bytes(k.trim().as_bytes()),
                http::HeaderValue::from_bytes(v.trim().as_bytes()),
            )
        {
            headers.append(name, val);
        }
    }
    let leftover = buf
        .get(head_end + 4..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated HTTP header delimiter"))?
        .to_vec();
    Ok((status, headers, leftover))
}

async fn read_h1_json_response(
    io: &mut RealmTransportIo,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(StatusCode, Vec<u8>)> {
    let (status, headers, mut buf) = read_h1_response_head(io, deadline, cancel).await?;
    // Realm never negotiates an upgrade. Bytes after a switch do not belong
    // to an HTTP body, even if the peer keeps the stream open.
    match status {
        StatusCode::SWITCHING_PROTOCOLS => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected Realm protocol switch"));
        }
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED => return Ok((status, Vec::new())),
        _ => {}
    }
    let resp_body = read_h1_response_body(io, &headers, &mut buf, deadline, cancel).await?;
    Ok((status, resp_body))
}

async fn read_h1_response_body(
    io: &mut RealmTransportIo,
    headers: &HeaderMap,
    buf: &mut Vec<u8>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<u8>> {
    if headers
        .get(http::header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return decode_h1_chunked_full(std::mem::take(buf), io, deadline, cancel).await;
    }
    if let Some(len_val) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len_val > MAX_JSON_BODY_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP body exceeds cap"));
        }
        while buf.len() < len_val {
            let mut tmp = [0u8; 2048];
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                res = io.read(&mut tmp) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = tmp.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "HTTP body read exceeded buffer")
            })?;
            buf.extend_from_slice(slice);
        }
        buf.truncate(len_val);
        return Ok(std::mem::take(buf));
    }
    loop {
        let mut tmp = [0u8; 2048];
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            res = io.read(&mut tmp) => res?,
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_JSON_BODY_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP body exceeds cap"));
        }
        let slice = tmp.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "HTTP body read exceeded buffer")
        })?;
        buf.extend_from_slice(slice);
    }
    Ok(std::mem::take(buf))
}

async fn decode_h1_chunked_prefix(
    leftover: Vec<u8>,
    io: &mut RealmTransportIo,
    cancel: &CancellationToken,
) -> io::Result<Vec<u8>> {
    // Wait: SSE stream can start cleanly if any initial buffered chunk is decoded; use raw Cursor-like drain.
    let mut raw = leftover;
    let mut out = Vec::new();
    while !raw.is_empty() {
        let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
            // Pull more until CRLF line complete.
            let mut b = [0u8; 256];
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(out),
                res = io.read(&mut b) => res?,
            };
            if n == 0 {
                break;
            }
            let slice = b.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "SSE chunk read exceeded buffer")
            })?;
            raw.extend_from_slice(slice);
            continue;
        };
        let line_bytes = raw.get(..pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated initial SSE chunk line")
        })?;
        let line = String::from_utf8_lossy(line_bytes).into_owned();
        raw.drain(..pos + 2);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad initial SSE chunk"))?;
        if size == 0 {
            break;
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SSE chunk size overflow"))?;
        while raw.len() < needed {
            let mut b = vec![0u8; (needed - raw.len()).max(256)];
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(out),
                res = io.read(&mut b) => res?,
            };
            if n == 0 {
                break;
            }
            let slice = b.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "SSE chunk read exceeded buffer")
            })?;
            raw.extend_from_slice(slice);
        }
        let take = size.min(raw.len());
        if let Some(chunk_bytes) = raw.get(..take) {
            out.extend_from_slice(chunk_bytes);
        }
        raw.drain(..take);
        if raw.starts_with(b"\r\n") {
            raw.drain(..2);
        }
    }
    Ok(out)
}

async fn decode_h1_chunked_full(
    mut raw: Vec<u8>,
    io: &mut RealmTransportIo,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let pos = loop {
            if let Some(p) = raw.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            let mut b = [0u8; 512];
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                res = io.read(&mut b) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = b.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "chunked read exceeded buffer")
            })?;
            raw.extend_from_slice(slice);
        };
        let size_bytes = raw.get(..pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated chunk size header")
        })?;
        let size_line = String::from_utf8_lossy(size_bytes).into_owned();
        raw.drain(..pos + 2);
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size == 0 {
            return Ok(out);
        }
        if out
            .len()
            .checked_add(size)
            .is_none_or(|total| total > MAX_JSON_BODY_BYTES)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunked JSON too large"));
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        while raw.len() < needed {
            let mut b = [0u8; 2048];
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                res = io.read(&mut b) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = b.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "chunked read exceeded buffer")
            })?;
            raw.extend_from_slice(slice);
        }
        let chunk_bytes = raw.get(..size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated chunk payload")
        })?;
        out.extend_from_slice(chunk_bytes);
        raw.drain(..needed);
    }
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod response_tests;
