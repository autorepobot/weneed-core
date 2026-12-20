// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared inbound authentication-failure fallback forwarding.
//!
//! Shared between `AnyTLS` and Trojan TLS/TCP inbounds without gating Trojan
//! builds on `transport-anytls`.

use std::io;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{
    AddressPlan, AnyTlsFallbackDest, AnyTlsFallbackPlan, DirectTarget, match_fallback,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::AddressSelector;

use weneed_stream_transport::proxy_protocol::encode_proxy_protocol_header;
use crate::plain_tcp::connect_plain_tcp_candidates;
use crate::raw_server_async_session::select_establishment;
use crate::server_resolution::ServerResolutionBackend;
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::sni_router::resolve_dest_addrs;
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_handshake::SocksHandshakeIoError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
use crate::socks_session::SocksSessionError;
use crate::vless_raw_state::RawSessionFacts;
use crate::{PlatformNetworkPurpose, TcpDispatchError};

const MAX_HTTP_SNIFF_BYTES: usize = 4096;

/// Monotonic idle timeout for draining `upstream -> client` after the client
/// sends clean TCP FIN (half-closes its write direction). Each chunk read from
/// or written toward the client refreshes the timer, so legitimate large
/// streaming responses after client `SHUT_WR` are never truncated while silent
/// half-open backends are reclaimed after 30 seconds of inactivity.
pub const INBOUND_FALLBACK_POST_CLIENT_EOF_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded grace window for flushing a graceful write-side close (TLS
/// `close_notify` + TCP FIN on TLS-terminated inbounds, or TCP FIN on plain
/// TCP inbounds) when an inbound fallback idle or post-EOF timer expires.
pub const INBOUND_FALLBACK_TIMEOUT_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InboundFallbackTimeouts {
    bidirectional_idle: Option<Duration>,
    post_client_eof_idle: Duration,
    post_backend_eof_idle: Option<Duration>,
    shutdown_grace: Duration,
}

fn resolve_inbound_fallback_timeouts(
    config: &weneed_config_adapter::CoreConfigPlan,
    inbound_tag: &str,
) -> InboundFallbackTimeouts {
    let inbound_policy = config
        .inbounds()
        .iter()
        .find(|inbound| inbound.tag() == inbound_tag)
        .and_then(weneed_config_adapter::InboundHandlerPlan::policy);
    let merged = config
        .connection_policy()
        .merge_session_policy(inbound_policy, None, None);
    InboundFallbackTimeouts {
        bidirectional_idle: (merged.conn_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(merged.conn_idle_timeout_secs)),
        post_client_eof_idle: INBOUND_FALLBACK_POST_CLIENT_EOF_IDLE_TIMEOUT,
        post_backend_eof_idle: (merged.uplink_only_secs > 0)
            .then(|| Duration::from_secs(merged.uplink_only_secs)),
        shutdown_grace: INBOUND_FALLBACK_TIMEOUT_SHUTDOWN_GRACE,
    }
}

fn touch_tracker(tracker: &std::sync::Mutex<tokio::time::Instant>, now: tokio::time::Instant) {
    let mut guard = tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = now;
}

async fn copy_fallback_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    direction_activity: &std::sync::Mutex<tokio::time::Instant>,
    any_activity: &std::sync::Mutex<tokio::time::Instant>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut batches = 0_u8;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.flush().await?;
            writer.shutdown().await?;
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        touch_tracker(direction_activity, now);
        touch_tracker(any_activity, now);
        let mut offset = 0;
        while offset < read {
            let slice = buffer.get(offset..read).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "fallback write slice out of bounds")
            })?;
            let written = writer.write(slice).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let now = tokio::time::Instant::now();
            touch_tracker(direction_activity, now);
            touch_tracker(any_activity, now);
            offset += written;
        }
        writer.flush().await?;
        batches = batches.wrapping_add(1);
        if batches == 16 {
            batches = 0;
            tokio::task::yield_now().await;
        }
    }
}

async fn wait_idle_since(
    last_activity: &std::sync::Mutex<tokio::time::Instant>,
    floor: tokio::time::Instant,
    idle_timeout: Duration,
) {
    loop {
        let anchor = {
            let guard = last_activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (*guard).max(floor)
        };
        let Some(deadline) = anchor.checked_add(idle_timeout) else {
            // A user-configured u64 timeout can exceed the platform clock's
            // representable deadline. Treat it as an effectively unbounded
            // idle timeout instead of panicking inside an established relay.
            std::future::pending::<()>().await;
            return;
        };
        tokio::time::sleep_until(deadline).await;
        let latest = {
            let guard = last_activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (*guard).max(floor)
        };
        if latest.elapsed() >= idle_timeout {
            return;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FallbackRelayExit {
    DirectionsClosed,
    Cancelled,
    BidirectionalIdleTimeout,
    PostClientEofTimeout,
    PostBackendEofTimeout,
}

async fn graceful_shutdown_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    grace: Duration,
    cancellation: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => true,
        outcome = tokio::time::timeout(grace, writer.shutdown()) => {
            // Best-effort graceful close on timeout; peer/transport errors or
            // slow-reader grace expiry simply proceed to drop the socket.
            match outcome {
                Ok(Ok(()) | Err(_)) | Err(_) => false,
            }
        }
    }
}

async fn finish_fallback_relay_exit<CW, UW>(
    exit: FallbackRelayExit,
    client_writer: &mut CW,
    upstream_writer: &mut UW,
    shutdown_grace: Duration,
    cancellation: &CancellationToken,
) -> AsyncRawSocksSessionTermination
where
    CW: AsyncWrite + Unpin,
    UW: AsyncWrite + Unpin,
{
    match exit {
        FallbackRelayExit::Cancelled => AsyncRawSocksSessionTermination::Cancelled,
        FallbackRelayExit::DirectionsClosed => AsyncRawSocksSessionTermination::DirectionsClosed,
        FallbackRelayExit::PostClientEofTimeout => {
            if graceful_shutdown_bounded(client_writer, shutdown_grace, cancellation).await {
                AsyncRawSocksSessionTermination::Cancelled
            } else {
                AsyncRawSocksSessionTermination::DirectionsClosed
            }
        }
        FallbackRelayExit::PostBackendEofTimeout => {
            if graceful_shutdown_bounded(upstream_writer, shutdown_grace, cancellation).await {
                AsyncRawSocksSessionTermination::Cancelled
            } else {
                AsyncRawSocksSessionTermination::DirectionsClosed
            }
        }
        FallbackRelayExit::BidirectionalIdleTimeout => {
            let cancelled = tokio::select! {
                biased;
                () = cancellation.cancelled() => true,
                outcome = tokio::time::timeout(shutdown_grace, async {
                    let (_client_res, _upstream_res) =
                        tokio::join!(client_writer.shutdown(), upstream_writer.shutdown());
                }) => match outcome {
                    Ok(()) | Err(_) => false,
                }
            };
            if cancelled {
                AsyncRawSocksSessionTermination::Cancelled
            } else {
                AsyncRawSocksSessionTermination::DirectionsClosed
            }
        }
    }
}

async fn relay_inbound_fallback_bidirectional<C, U>(
    client: C,
    upstream: U,
    cancellation: &CancellationToken,
    timeouts: InboundFallbackTimeouts,
) -> AsyncRawSocksSessionTermination
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut upstream_reader, mut upstream_writer) = tokio::io::split(upstream);
    let started_at = tokio::time::Instant::now();
    let any_activity = std::sync::Mutex::new(started_at);
    let client_activity = std::sync::Mutex::new(started_at);
    let backend_activity = std::sync::Mutex::new(started_at);

    let exit = {
        let transfer = async {
            let c2u = copy_fallback_half(
                &mut client_reader,
                &mut upstream_writer,
                &client_activity,
                &any_activity,
            );
            let u2c = copy_fallback_half(
                &mut upstream_reader,
                &mut client_writer,
                &backend_activity,
                &any_activity,
            );
            tokio::pin!(c2u);
            tokio::pin!(u2c);
            tokio::select! {
                c2u_res = &mut c2u => {
                    if c2u_res.is_err() {
                        return FallbackRelayExit::DirectionsClosed;
                    }
                    let client_eof_at = tokio::time::Instant::now();
                    tokio::select! {
                        biased;
                        _u2c_res = &mut u2c => FallbackRelayExit::DirectionsClosed,
                        () = wait_idle_since(
                            &backend_activity,
                            client_eof_at,
                            timeouts.post_client_eof_idle,
                        ) => FallbackRelayExit::PostClientEofTimeout,
                    }
                }
                u2c_res = &mut u2c => {
                    if u2c_res.is_err() {
                        return FallbackRelayExit::DirectionsClosed;
                    }
                    if let Some(post_backend_idle) = timeouts.post_backend_eof_idle {
                        let backend_eof_at = tokio::time::Instant::now();
                        tokio::select! {
                            biased;
                            _c2u_res = &mut c2u => FallbackRelayExit::DirectionsClosed,
                            () = wait_idle_since(
                                &client_activity,
                                backend_eof_at,
                                post_backend_idle,
                            ) => FallbackRelayExit::PostBackendEofTimeout,
                        }
                    } else {
                        match c2u.await {
                            Ok(()) | Err(_) => FallbackRelayExit::DirectionsClosed,
                        }
                    }
                }
            }
        };

        let idle_wait = async {
            if let Some(idle) = timeouts.bidirectional_idle {
                wait_idle_since(&any_activity, started_at, idle).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            biased;
            () = cancellation.cancelled() => FallbackRelayExit::Cancelled,
            outcome = transfer => outcome,
            () = idle_wait => FallbackRelayExit::BidirectionalIdleTimeout,
        }
    };

    finish_fallback_relay_exit(
        exit,
        &mut client_writer,
        &mut upstream_writer,
        timeouts.shutdown_grace,
        cancellation,
    )
    .await
}

#[must_use]
pub fn looks_like_http1_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
        b"TRACE ",
    ];
    if buf.is_empty() {
        return false;
    }
    METHODS.iter().any(|m| {
        if buf.len() <= m.len() {
            m.starts_with(buf)
        } else {
            buf.starts_with(m)
        }
    })
}

#[must_use]
pub fn extract_http1_request_path(buf: &[u8]) -> Option<&[u8]> {
    let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let raw_line = buf.get(..line_end)?;
    let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let rest = line.get(sp1 + 1..)?;
    let sp2 = rest.iter().position(|&b| b == b' ')?;
    let target = rest.get(..sp2)?;
    if target.is_empty() {
        return None;
    }
    Some(match target.iter().position(|&b| b == b'?') {
        Some(q) => target.get(..q).unwrap_or(target),
        None => target,
    })
}

/// Resolves a fallback destination target to ordered candidate [`SocketAddr`] values.
///
/// # Errors
///
/// Returns [`TcpDispatchError`] if domain resolution fails, times out, or is cancelled.
pub async fn resolve_fallback_dest_addrs(
    target: &DirectTarget,
    backend: &ServerResolutionBackend,
    selector: &dyn AddressSelector,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, TcpDispatchError> {
    if let AddressPlan::Ip(ip) = &target.host {
        return Ok(vec![SocketAddr::new(ip.to_canonical(), target.port)]);
    }
    resolve_dest_addrs(target, backend, selector, deadline, cancellation).await
}

/// Resolves a fallback destination target to a concrete primary [`SocketAddr`].
///
/// # Errors
///
/// Returns [`TcpDispatchError`] if domain resolution fails, times out, or is cancelled.
pub async fn resolve_fallback_dest_addr(
    target: &DirectTarget,
    backend: &ServerResolutionBackend,
    selector: &dyn AddressSelector,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<SocketAddr, TcpDispatchError> {
    resolve_fallback_dest_addrs(target, backend, selector, deadline, cancellation)
        .await?
        .into_iter()
        .next()
        .ok_or(TcpDispatchError::DnsNoAddress)
}

fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

/// Handles an authentication-failure fallback connection by sniffing optional HTTP path,
/// matching fallback rules, and relaying bidirectionally to the fallback TCP or Unix backend.
///
/// # Errors
///
/// Returns [`AsyncSocksSessionError`] if no fallback matches or dialing/relaying the fallback fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Public inbound fallback entry point accepts stream, replay buffer, fallback rules, SNI/ALPN, peer, deadline, services, and cancellation"
)]
pub async fn handle_inbound_fallback<IO, O>(
    io: IO,
    replay_buf: Vec<u8>,
    fallbacks: &[AnyTlsFallbackPlan],
    purpose: PlatformNetworkPurpose,
    inbound_tag: &str,
    conn_sni: String,
    conn_alpn: String,
    verified_peer: Option<SocketAddr>,
    deadline: Instant,
    services: &InboundServices,
    cancellation: &CancellationToken,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    O: AsyncSocksSessionObserver + ?Sized,
{
    handle_inbound_fallback_dyn(
        Box::new(io),
        replay_buf,
        fallbacks,
        purpose,
        inbound_tag,
        conn_sni,
        conn_alpn,
        verified_peer,
        deadline,
        services,
        cancellation,
        handshake_guard.into_dyn(),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Internal dynamic fallback handler performs HTTP path sniffing, rule matching, PROXY header injection, and TCP/Unix relay"
)]
async fn handle_inbound_fallback_dyn(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    mut replay_buf: Vec<u8>,
    fallbacks: &[AnyTlsFallbackPlan],
    purpose: PlatformNetworkPurpose,
    inbound_tag: &str,
    conn_sni: String,
    conn_alpn: String,
    verified_peer: Option<SocketAddr>,
    deadline: Instant,
    services: &InboundServices,
    cancellation: &CancellationToken,
    handshake_guard: crate::inbound::DynHandshakeDropGuard<'_>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    if fallbacks.is_empty() {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    }

    let needs_http_path = fallbacks.iter().any(|fb| !fb.path.is_empty());
    let mut http_path: Option<&[u8]> = None;
    if needs_http_path && looks_like_http1_prefix(&replay_buf) {
        let mut sniff_byte = [0u8; 256];
        while !replay_buf.contains(&b'\n') && replay_buf.len() < MAX_HTTP_SNIFF_BYTES {
            let room = MAX_HTTP_SNIFF_BYTES - replay_buf.len();
            let to_read = room.min(sniff_byte.len());
            let Some(dst) = sniff_byte.get_mut(..to_read) else {
                break;
            };
            match select_establishment(io.read(dst), Some(deadline), cancellation).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Some(slice) = sniff_byte.get(..n) {
                        replay_buf.extend_from_slice(slice);
                    }
                }
            }
        }
        http_path = extract_http1_request_path(&replay_buf);
    }

    let Some(fb) = match_fallback(fallbacks, &conn_sni, &conn_alpn, http_path) else {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    };

    drop(handshake_guard);
    let timeouts = resolve_inbound_fallback_timeouts(services.table.config(), inbound_tag);
    let dial_deadline = deadline.max(Instant::now() + Duration::from_secs(5));

    match &fb.dest {
        AnyTlsFallbackDest::Tcp(target) => {
            let backend_addrs = resolve_fallback_dest_addrs(
                target,
                &services.resolution_backend,
                services.selector.as_ref(),
                dial_deadline,
                cancellation,
            )
            .await
            .map_err(SocksSessionError::Dispatch)?;

            let candidates: Vec<(SocketAddr, Option<IpAddr>)> =
                backend_addrs.into_iter().map(|addr| (addr, None)).collect();
            let facts = RawSessionFacts::new();
            let (mut upstream, lease, reservation) = match connect_plain_tcp_candidates(
                &services.platform,
                purpose,
                &candidates,
                dial_deadline,
                None,
                cancellation,
                &facts,
            )
            .await
            {
                Ok(connected) => connected,
                Err(_) if cancellation.is_cancelled() => {
                    return Ok(AsyncRawSocksSessionTermination::Cancelled);
                }
                Err(_) => {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation {
                        kind: io::ErrorKind::ConnectionRefused,
                    })
                    .into());
                }
            };

            if fb.proxy_protocol > 0 {
                let fallback_peer = candidates.first().map_or_else(
                    || SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
                    |(addr, _)| *addr,
                );
                let connected_backend_addr = upstream.peer_addr().map_or(fallback_peer, |addr| {
                    SocketAddr::new(addr.ip().to_canonical(), addr.port())
                });
                let encoded = encode_proxy_protocol_header(
                    fb.proxy_protocol,
                    verified_peer,
                    connected_backend_addr,
                );
                if !encoded.bytes.is_empty()
                    && select_establishment(upstream.write_all(&encoded.bytes), Some(dial_deadline), cancellation)
                        .await
                        .is_err()
                {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                }
            }
            if select_establishment(
                async {
                    upstream.write_all(&replay_buf).await?;
                    upstream.flush().await
                },
                Some(dial_deadline),
                cancellation,
            )
            .await
            .is_err()
            {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            }

            let termination =
                relay_inbound_fallback_bidirectional(io, upstream, cancellation, timeouts).await;
            drop(reservation);
            drop(lease);
            Ok(termination)
        }
        AnyTlsFallbackDest::Unix(path) => {
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
            }
            #[cfg(unix)]
            {
                let mut upstream = match select_establishment(
                    weneed_platform_net::listener_socket::connect_unix_stream(path.as_ref()),
                    Some(dial_deadline),
                    cancellation,
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(_) if cancellation.is_cancelled() => {
                        return Ok(AsyncRawSocksSessionTermination::Cancelled);
                    }
                    Err(_) => {
                        return Err(SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation {
                            kind: io::ErrorKind::ConnectionRefused,
                        })
                        .into());
                    }
                };
                if fb.proxy_protocol > 0 {
                    let unix_dst = match verified_peer {
                        Some(SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
                        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    };
                    let encoded =
                        encode_proxy_protocol_header(fb.proxy_protocol, verified_peer, unix_dst);
                    if !encoded.bytes.is_empty()
                        && select_establishment(
                            upstream.write_all(&encoded.bytes),
                            Some(dial_deadline),
                            cancellation,
                        )
                        .await
                        .is_err()
                    {
                        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                    }
                }
                if select_establishment(
                    async {
                        upstream.write_all(&replay_buf).await?;
                        upstream.flush().await
                    },
                    Some(dial_deadline),
                    cancellation,
                )
                .await
                .is_err()
                {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                }
                Ok(relay_inbound_fallback_bidirectional(io, upstream, cancellation, timeouts).await)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use super::*;

    async fn relay_inbound_fallback_bidirectional_with_timeout<C, U>(
        client: C,
        upstream: U,
        cancellation: &CancellationToken,
        post_client_eof_backend_idle_timeout: Duration,
    ) -> AsyncRawSocksSessionTermination
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        relay_inbound_fallback_bidirectional(
            client,
            upstream,
            cancellation,
            InboundFallbackTimeouts {
                bidirectional_idle: Some(Duration::from_secs(300)),
                post_client_eof_idle: post_client_eof_backend_idle_timeout,
                post_backend_eof_idle: Some(Duration::from_secs(5)),
                shutdown_grace: INBOUND_FALLBACK_TIMEOUT_SHUTDOWN_GRACE,
            },
        )
        .await
    }

    struct ShutdownCountingIo<IO> {
        inner: IO,
        shutdown_calls: Arc<AtomicUsize>,
    }

    impl<IO> ShutdownCountingIo<IO> {
        fn new(inner: IO) -> (Self, Arc<AtomicUsize>) {
            let counter = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    inner,
                    shutdown_calls: Arc::clone(&counter),
                },
                counter,
            )
        }
    }

    impl<IO: AsyncRead + Unpin> AsyncRead for ShutdownCountingIo<IO> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<IO: AsyncWrite + Unpin> AsyncWrite for ShutdownCountingIo<IO> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_calls.fetch_add(1, Ordering::AcqRel);
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn post_client_eof_silent_backend_reclaims_after_idle_timeout() {
        let (mut client_peer, client_relay) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_relay) = tokio::io::duplex(4096);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional_with_timeout(
                client_relay,
                backend_relay,
                &relay_cancel,
                Duration::from_millis(120),
            )
            .await
        });

        client_peer
            .write_all(b"GET / HTTP/1.0\r\n\r\n")
            .await
            .expect("client writes request");
        client_peer.shutdown().await.expect("client sends clean FIN");

        let mut req = Vec::new();
        backend_peer
            .read_to_end(&mut req)
            .await
            .expect("backend receives request and client FIN");
        assert_eq!(req, b"GET / HTTP/1.0\r\n\r\n");

        // Backend intentionally stays silent and keeps its write half open.
        let started = Instant::now();
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("post-FIN backend idle timeout must reclaim silent backend")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "silent backend took too long to reclaim: {:?}",
            started.elapsed()
        );
        drop(backend_peer);
    }

    #[tokio::test]
    async fn post_client_eof_streaming_backend_refreshes_idle_timeout_without_truncation() {
        let (mut client_peer, client_relay) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_relay) = tokio::io::duplex(4096);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional_with_timeout(
                client_relay,
                backend_relay,
                &relay_cancel,
                Duration::from_millis(400),
            )
            .await
        });

        client_peer
            .write_all(b"GET /stream HTTP/1.0\r\n\r\n")
            .await
            .expect("client writes request");
        client_peer.shutdown().await.expect("client sends clean FIN");

        let backend_task = tokio::spawn(async move {
            let mut req = Vec::new();
            backend_peer
                .read_to_end(&mut req)
                .await
                .expect("backend reads request");
            assert_eq!(req, b"GET /stream HTTP/1.0\r\n\r\n");
            // Stream 4 chunks spaced 150 ms apart (total ~600 ms > 400 ms idle timeout).
            for chunk in [b"chunk-1-", b"chunk-2-", b"chunk-3-", b"chunk-4!"] {
                tokio::time::sleep(Duration::from_millis(150)).await;
                backend_peer
                    .write_all(chunk)
                    .await
                    .expect("backend writes streaming chunk");
            }
            backend_peer
                .shutdown()
                .await
                .expect("backend sends clean FIN");
        });

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client_peer.read_to_end(&mut received))
            .await
            .expect("client receives full streamed response")
            .expect("client read succeeds");
        assert_eq!(received, b"chunk-1-chunk-2-chunk-3-chunk-4!");

        backend_task.await.expect("backend task joins");
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay finishes cleanly")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
    }

    #[tokio::test]
    async fn post_client_eof_gives_full_idle_window_even_after_slow_client_upload() {
        let (mut client_peer, client_relay) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_relay) = tokio::io::duplex(4096);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional_with_timeout(
                client_relay,
                backend_relay,
                &relay_cancel,
                Duration::from_millis(350),
            )
            .await
        });

        // Client takes longer than idle_timeout (450 ms > 350 ms) before sending FIN
        // while backend has not sent any bytes yet.
        client_peer
            .write_all(b"POST /slow ")
            .await
            .expect("client writes first part");
        tokio::time::sleep(Duration::from_millis(450)).await;
        client_peer
            .write_all(b"done")
            .await
            .expect("client writes second part");
        client_peer.shutdown().await.expect("client sends FIN");

        let backend_task = tokio::spawn(async move {
            let mut req = Vec::new();
            backend_peer
                .read_to_end(&mut req)
                .await
                .expect("backend reads full upload");
            assert_eq!(req, b"POST /slow done");
            tokio::time::sleep(Duration::from_millis(120)).await;
            backend_peer
                .write_all(b"200 OK")
                .await
                .expect("backend writes reply");
            backend_peer.shutdown().await.expect("backend closes");
        });

        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client_peer.read_to_end(&mut reply))
            .await
            .expect("client receives reply")
            .expect("client read succeeds");
        assert_eq!(reply, b"200 OK");

        backend_task.await.expect("backend joins");
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay finishes")
            .expect("relay joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
    }

    #[tokio::test]
    async fn cancellation_interrupts_inbound_fallback_post_fin_drain_immediately() {
        let (mut client_peer, client_relay) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_relay) = tokio::io::duplex(4096);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional_with_timeout(
                client_relay,
                backend_relay,
                &relay_cancel,
                Duration::from_secs(30),
            )
            .await
        });

        client_peer
            .write_all(b"GET /cancel HTTP/1.0\r\n\r\n")
            .await
            .expect("client writes request");
        client_peer.shutdown().await.expect("client sends FIN");
        let mut req = Vec::new();
        backend_peer
            .read_to_end(&mut req)
            .await
            .expect("backend sees FIN");

        let started = Instant::now();
        cancellation.cancel();
        let termination = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("cancellation must interrupt post-FIN drain immediately")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(backend_peer);
    }

    #[tokio::test]
    async fn bidirectional_silent_inbound_fallback_closes_gracefully_after_idle_timeout() {
        let (mut client_peer, client_raw) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_raw) = tokio::io::duplex(4096);
        let (client_relay, client_shutdowns) = ShutdownCountingIo::new(client_raw);
        let (backend_relay, backend_shutdowns) = ShutdownCountingIo::new(backend_raw);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional(
                client_relay,
                backend_relay,
                &relay_cancel,
                InboundFallbackTimeouts {
                    bidirectional_idle: Some(Duration::from_millis(120)),
                    post_client_eof_idle: Duration::from_secs(30),
                    post_backend_eof_idle: Some(Duration::from_secs(5)),
                    shutdown_grace: Duration::from_millis(500),
                },
            )
            .await
        });

        let started = Instant::now();
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("bidirectional idle timeout must reclaim completely silent relay")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "bidirectional idle fired too early: {:?}",
            started.elapsed()
        );
        assert!(
            client_shutdowns.load(Ordering::Acquire) >= 1,
            "client side must receive graceful shutdown (TLS close_notify + FIN)"
        );
        assert!(
            backend_shutdowns.load(Ordering::Acquire) >= 1,
            "backend side must receive graceful shutdown"
        );
        let mut buf = [0_u8; 8];
        assert_eq!(
            client_peer.read(&mut buf).await.expect("client sees clean EOF"),
            0
        );
        assert_eq!(
            backend_peer.read(&mut buf).await.expect("backend sees clean EOF"),
            0
        );
    }

    #[tokio::test]
    async fn post_client_eof_timeout_performs_graceful_client_shutdown() {
        let (mut client_peer, client_raw) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_raw) = tokio::io::duplex(4096);
        let (client_relay, client_shutdowns) = ShutdownCountingIo::new(client_raw);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional_with_timeout(
                client_relay,
                backend_raw,
                &relay_cancel,
                Duration::from_millis(100),
            )
            .await
        });

        client_peer
            .write_all(b"GET /grace HTTP/1.0\r\n\r\n")
            .await
            .expect("client writes request");
        client_peer.shutdown().await.expect("client sends FIN");

        let mut req = Vec::new();
        backend_peer
            .read_to_end(&mut req)
            .await
            .expect("backend sees request + FIN");

        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("post-client-EOF idle timeout must reclaim silent backend")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
        assert!(
            client_shutdowns.load(Ordering::Acquire) >= 1,
            "post-client-EOF timeout must invoke client_writer.shutdown() for TLS close_notify + FIN"
        );
        drop(backend_peer);
    }

    #[tokio::test]
    async fn post_backend_eof_silent_client_reclaims_after_idle_timeout() {
        let (mut client_peer, client_raw) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_raw) = tokio::io::duplex(4096);
        let (client_relay, client_shutdowns) = ShutdownCountingIo::new(client_raw);
        let (backend_relay, backend_shutdowns) = ShutdownCountingIo::new(backend_raw);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional(
                client_relay,
                backend_relay,
                &relay_cancel,
                InboundFallbackTimeouts {
                    bidirectional_idle: Some(Duration::from_secs(300)),
                    post_client_eof_idle: Duration::from_secs(30),
                    post_backend_eof_idle: Some(Duration::from_millis(120)),
                    shutdown_grace: Duration::from_millis(500),
                },
            )
            .await
        });

        backend_peer
            .write_all(b"HTTP/1.0 200 OK\r\n\r\ndone")
            .await
            .expect("backend writes reply");
        backend_peer.shutdown().await.expect("backend sends FIN");

        let mut reply = Vec::new();
        client_peer
            .read_to_end(&mut reply)
            .await
            .expect("client receives reply and backend FIN");
        assert_eq!(reply, b"HTTP/1.0 200 OK\r\n\r\ndone");

        // Client intentionally stays silent and never sends FIN.
        let started = Instant::now();
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("post-backend-EOF idle timeout must reclaim silent client")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "post-backend-EOF idle expired too early: {:?}",
            started.elapsed()
        );
        assert!(client_shutdowns.load(Ordering::Acquire) >= 1);
        assert!(backend_shutdowns.load(Ordering::Acquire) >= 1);
        drop(client_peer);
    }

    #[tokio::test]
    async fn post_backend_eof_active_client_upload_refreshes_idle_timeout() {
        let (mut client_peer, client_relay) = tokio::io::duplex(4096);
        let (mut backend_peer, backend_relay) = tokio::io::duplex(4096);
        let cancellation = CancellationToken::new();

        let relay_cancel = cancellation.clone();
        let relay = tokio::spawn(async move {
            relay_inbound_fallback_bidirectional(
                client_relay,
                backend_relay,
                &relay_cancel,
                InboundFallbackTimeouts {
                    bidirectional_idle: Some(Duration::from_secs(300)),
                    post_client_eof_idle: Duration::from_secs(30),
                    post_backend_eof_idle: Some(Duration::from_millis(400)),
                    shutdown_grace: Duration::from_millis(500),
                },
            )
            .await
        });

        // Backend closes its write half immediately while keeping read half open.
        backend_peer
            .shutdown()
            .await
            .expect("backend sends early FIN");
        let mut eof_probe = [0_u8; 4];
        assert_eq!(
            client_peer
                .read(&mut eof_probe)
                .await
                .expect("client observes backend FIN"),
            0
        );

        let upload_task = tokio::spawn(async move {
            // Stream 4 chunks spaced 150 ms apart (~600 ms total > 400 ms idle timeout).
            for chunk in [b"up-1-", b"up-2-", b"up-3-", b"up-4!"] {
                tokio::time::sleep(Duration::from_millis(150)).await;
                client_peer
                    .write_all(chunk)
                    .await
                    .expect("client writes chunk");
            }
            client_peer.shutdown().await.expect("client sends FIN");
        });

        let mut uploaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), backend_peer.read_to_end(&mut uploaded))
            .await
            .expect("backend reads full client upload")
            .expect("backend read succeeds");
        assert_eq!(uploaded, b"up-1-up-2-up-3-up-4!");

        upload_task.await.expect("upload task joins");
        let termination = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay finishes cleanly")
            .expect("relay task joins");
        assert_eq!(termination, AsyncRawSocksSessionTermination::DirectionsClosed);
    }

    #[test]
    fn resolve_inbound_fallback_timeouts_honors_inbound_policy_and_zero_disable() {
        let cfg = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "connectionPolicy": {
                        "connIdleTimeoutSecs": 300,
                        "uplinkOnlySecs": 5,
                        "profiles": {
                            "custom": {"connIdleTimeoutSecs": 90, "uplinkOnlySecs": 7},
                            "unlimited": {"connIdleTimeoutSecs": 0, "uplinkOnlySecs": 0}
                        }
                    }
                },
                "inbound": [
                    {"tag": "in-default", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10001}},
                    {"tag": "in-custom", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10002}, "policy": "custom"},
                    {"tag": "in-zero", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10003}, "policy": "unlimited"}
                ],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            }"#,
        )
        .expect("parse policy config");

        let def = resolve_inbound_fallback_timeouts(&cfg, "in-default");
        assert_eq!(def.bidirectional_idle, Some(Duration::from_secs(300)));
        assert_eq!(def.post_backend_eof_idle, Some(Duration::from_secs(5)));
        assert_eq!(def.post_client_eof_idle, INBOUND_FALLBACK_POST_CLIENT_EOF_IDLE_TIMEOUT);

        let custom = resolve_inbound_fallback_timeouts(&cfg, "in-custom");
        assert_eq!(custom.bidirectional_idle, Some(Duration::from_secs(90)));
        assert_eq!(custom.post_backend_eof_idle, Some(Duration::from_secs(7)));

        let zero = resolve_inbound_fallback_timeouts(&cfg, "in-zero");
        assert_eq!(zero.bidirectional_idle, None);
        assert_eq!(zero.post_backend_eof_idle, None);
    }

    #[tokio::test(start_paused = true)]
    async fn unrepresentable_idle_deadline_remains_pending_without_overflow() {
        let activity = std::sync::Mutex::new(tokio::time::Instant::now());
        let wait = wait_idle_since(
            &activity,
            tokio::time::Instant::now(),
            Duration::from_secs(u64::MAX),
        );
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut wait)
                .await
                .is_err(),
            "an unrepresentable idle deadline must remain pending rather than panic"
        );
    }
}
