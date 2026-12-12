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

            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    drop(reservation);
                    drop(lease);
                    Ok(AsyncRawSocksSessionTermination::Cancelled)
                }
                _ = tokio::io::copy_bidirectional(&mut io, &mut upstream) => {
                    drop(reservation);
                    drop(lease);
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
            }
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
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => Ok(AsyncRawSocksSessionTermination::Cancelled),
                    _ = tokio::io::copy_bidirectional(&mut io, &mut upstream) => {
                        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                    }
                }
            }
        }
    }
}
