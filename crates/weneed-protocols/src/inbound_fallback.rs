// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared inbound authentication-failure fallback forwarding.
//!
//! Shared between `AnyTLS` and Trojan TLS/TCP inbounds without gating Trojan
//! builds on `transport-anytls`.

use std::io;
#[cfg(unix)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{
    AddressPlan, AnyTlsFallbackDest, AnyTlsFallbackPlan, DirectTarget, match_fallback,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::AddressSelector;

use crate::proxy_protocol::encode_proxy_protocol_header;
use crate::raw_native::connect_plain_tcp;
use crate::raw_server_async_session::select_establishment;
use crate::server_resolution::ServerResolutionBackend;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices, resolve_dest_addr};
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

async fn copy_fallback_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    last_activity: Option<&std::sync::Mutex<tokio::time::Instant>>,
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
        if let Some(tracker) = last_activity {
            let mut guard = tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = tokio::time::Instant::now();
        }
        let mut offset = 0;
        while offset < read {
            let slice = buffer.get(offset..read).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "fallback write slice out of bounds")
            })?;
            let written = writer.write(slice).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if let Some(tracker) = last_activity {
                let mut guard = tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = tokio::time::Instant::now();
            }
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

async fn wait_backend_idle_after_client_eof(
    last_activity: &std::sync::Mutex<tokio::time::Instant>,
    client_eof_at: tokio::time::Instant,
    idle_timeout: Duration,
) {
    loop {
        let anchor = {
            let guard = last_activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (*guard).max(client_eof_at)
        };
        tokio::time::sleep_until(anchor + idle_timeout).await;
        let latest = {
            let guard = last_activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (*guard).max(client_eof_at)
        };
        if tokio::time::Instant::now() >= latest + idle_timeout {
            return;
        }
    }
}

async fn relay_inbound_fallback_bidirectional<C, U>(
    client: C,
    upstream: U,
    cancellation: &CancellationToken,
) -> AsyncRawSocksSessionTermination
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_inbound_fallback_bidirectional_with_timeout(
        client,
        upstream,
        cancellation,
        INBOUND_FALLBACK_POST_CLIENT_EOF_IDLE_TIMEOUT,
    )
    .await
}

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
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut upstream_reader, mut upstream_writer) = tokio::io::split(upstream);
    let backend_last_activity = std::sync::Mutex::new(tokio::time::Instant::now());

    let transfer = async {
        let c2u = copy_fallback_half(&mut client_reader, &mut upstream_writer, None);
        let u2c = copy_fallback_half(
            &mut upstream_reader,
            &mut client_writer,
            Some(&backend_last_activity),
        );
        tokio::pin!(c2u);
        tokio::pin!(u2c);
        tokio::select! {
            c2u_res = &mut c2u => {
                c2u_res?;
                let client_eof_at = tokio::time::Instant::now();
                tokio::select! {
                    biased;
                    u2c_res = &mut u2c => u2c_res,
                    () = wait_backend_idle_after_client_eof(
                        &backend_last_activity,
                        client_eof_at,
                        post_client_eof_backend_idle_timeout,
                    ) => Ok(()),
                }
            }
            u2c_res = &mut u2c => {
                u2c_res?;
                c2u.await
            }
        }
    };

    tokio::select! {
        biased;
        () = cancellation.cancelled() => AsyncRawSocksSessionTermination::Cancelled,
        result = transfer => match result {
            Ok(()) | Err(_) => AsyncRawSocksSessionTermination::DirectionsClosed,
        },
    }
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

/// Resolves a fallback destination target to a concrete [`SocketAddr`].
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
    if let AddressPlan::Ip(ip) = &target.host {
        return Ok(SocketAddr::new(ip.to_canonical(), target.port));
    }
    resolve_dest_addr(target, backend, selector, deadline, cancellation).await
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
    conn_sni: String,
    conn_alpn: String,
    verified_peer: Option<SocketAddr>,
    deadline: Instant,
    services: &SniRouterServices,
    cancellation: &CancellationToken,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    O: AsyncSocksSessionObserver + ?Sized,
{
    handle_inbound_fallback_dyn(
        Box::new(io),
        replay_buf,
        fallbacks,
        purpose,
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
    conn_sni: String,
    conn_alpn: String,
    verified_peer: Option<SocketAddr>,
    deadline: Instant,
    services: &SniRouterServices,
    cancellation: &CancellationToken,
    handshake_guard: crate::sni_router::DynHandshakeDropGuard<'_>,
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
    let dial_deadline = deadline.max(Instant::now() + Duration::from_secs(5));

    match &fb.dest {
        AnyTlsFallbackDest::Tcp(target) => {
            let backend_addr = resolve_fallback_dest_addr(
                target,
                &services.resolution_backend,
                services.selector.as_ref(),
                dial_deadline,
                cancellation,
            )
            .await
            .map_err(SocksSessionError::Dispatch)?;

            let facts = RawSessionFacts::new();
            let (mut upstream, lease, reservation) = match connect_plain_tcp(
                &services.platform,
                purpose,
                backend_addr,
                None,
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
                let encoded =
                    encode_proxy_protocol_header(fb.proxy_protocol, verified_peer, backend_addr);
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
                relay_inbound_fallback_bidirectional(io, upstream, cancellation).await;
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
                    crate::listener_socket::connect_unix_stream(path.as_ref()),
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
                Ok(relay_inbound_fallback_bidirectional(io, upstream, cancellation).await)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                Duration::from_millis(180),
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
            // Stream 4 chunks spaced 80 ms apart (total ~320 ms > 180 ms idle timeout).
            for chunk in [b"chunk-1-", b"chunk-2-", b"chunk-3-", b"chunk-4!"] {
                tokio::time::sleep(Duration::from_millis(80)).await;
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
                Duration::from_millis(200),
            )
            .await
        });

        // Client takes longer than idle_timeout (260 ms > 200 ms) before sending FIN
        // while backend has not sent any bytes yet.
        client_peer
            .write_all(b"POST /slow ")
            .await
            .expect("client writes first part");
        tokio::time::sleep(Duration::from_millis(260)).await;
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
            tokio::time::sleep(Duration::from_millis(80)).await;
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
}
