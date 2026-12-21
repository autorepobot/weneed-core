// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async bidirectional relay for the raw async server.
//! Two direction futures live inside the single session task; the executor
//! alternates them, so no per-connection thread, mutex or FIFO gate exists.
//! Directional EOF propagates independently (plain FIN, TLS `close_notify`),
//! cancellation is always the whole-session outcome, and target writes are
//! counted-exact by construction: `write_all` advances only by successful
//! counts and any error is terminal without retry or replay.

use std::io;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::raw_server_async_observe::{
    ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver,
};
use crate::raw_server_async_session::{RawAsyncServerDeadline, RawAsyncServerEof};
use weneed_stream_transport::reality_async::RustlsAsyncStream;

/// Per-direction application relay buffer (unchanged from sync).
const RELAY_BUFFER_BYTES: usize = 16 * 1024;

/// A session-local read boundary. Only target reads stop synthetically;
/// client reads retain WS/codec caches until the real WS logical EOF.
/// Neither direction loses its partially written buffer or pending flush.
#[cfg(feature = "transport-ws")]
pub struct WsReadBoundary<'a> {
    stopped: std::sync::atomic::AtomicBool,
    first_eof: tokio::sync::Notify,
    budget: &'a crate::ws_transport::WsCloseBudget,
}

#[cfg(feature = "transport-ws")]
impl<'a> WsReadBoundary<'a> {
    #[must_use]
    pub fn new(budget: &'a crate::ws_transport::WsCloseBudget) -> Self {
        Self {
            stopped: std::sync::atomic::AtomicBool::new(false),
            first_eof: tokio::sync::Notify::new(),
            budget,
        }
    }

    pub fn client_reader<'b, R>(&'b self, reader: &'b mut R) -> WsStopReader<'b, 'a, R> {
        WsStopReader {
            reader,
            boundary: self,
            stop_at_boundary: false,
        }
    }

    pub fn target_reader<'b, R>(&'b self, reader: &'b mut R) -> WsStopReader<'b, 'a, R> {
        WsStopReader {
            reader,
            boundary: self,
            stop_at_boundary: true,
        }
    }

    pub async fn first_eof(&self) {
        self.first_eof.notified().await;
    }

    pub async fn close_expired(&self) -> io::Error {
        // Maintenance may receive peer Close while both copy futures own
        // pending target I/O. No copy has to read EOF before that first D
        // bounds the session; waiting here neither starts nor renews D.
        self.budget.expired().await;
        io::Error::new(
            io::ErrorKind::TimedOut,
            "WS close budget expired before relay EOF",
        )
    }

    pub fn begin(&self) -> Instant {
        // Starting here, at the actual read boundary, also bounds any
        // transform.finish output or target shutdown before its future ends.
        let deadline = self.budget.begin();
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        self.first_eof.notify_one();
        deadline
    }
}

#[cfg(feature = "transport-ws")]
pub struct WsStopReader<'a, 'b, R> {
    reader: &'a mut R,
    boundary: &'a WsReadBoundary<'b>,
    stop_at_boundary: bool,
}

#[cfg(feature = "transport-ws")]
impl<R: AsyncRead + Unpin> AsyncRead for WsStopReader<'_, '_, R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stop_at_boundary
            && this
                .boundary
                .stopped
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return std::task::Poll::Ready(Ok(()));
        }
        let available = output.remaining();
        let filled = output.filled().len();
        let result = std::pin::Pin::new(&mut *this.reader).poll_read(cx, output);
        if available != 0
            && matches!(result, std::task::Poll::Ready(Ok(())))
            && output.filled().len() == filled
        {
            this.boundary.begin();
        }
        result
    }
}

/// WS has a whole-connection close. The first EOF stops new target reads;
/// both copy futures retain already-owned output. After downlink drains,
/// WS shutdown runs alongside uplink until the real WS logical EOF.
/// No independent TCP upload EOF is promised by this relay.
///
/// # Errors
/// Returns transport I/O errors or close-budget expiration timeouts.
#[cfg(feature = "transport-ws")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Borrowed directional owners stay in one session"
)]
pub async fn relay_ws_directions<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    close_budget: &crate::ws_transport::WsCloseBudget,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    relay_ws_directions_aligned(
        client_reader,
        client_writer,
        target_reader,
        target_writer,
        uplink_prefix,
        cancellation,
        observer,
        close_budget,
        None,
    )
    .await
}

/// Relays a WebSocket session with an optional aligned downlink read chunk size.
///
/// # Errors
/// Returns transport I/O errors or close-budget expiration timeouts.
#[cfg(feature = "transport-ws")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Borrowed directional owners stay in one session"
)]
pub async fn relay_ws_directions_aligned<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    close_budget: &crate::ws_transport::WsCloseBudget,
    client_preferred_write_chunk: Option<usize>,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    let deadline = {
        let boundary = WsReadBoundary::new(close_budget);
        let mut client_reader = boundary.client_reader(client_reader);
        let mut target_reader = boundary.target_reader(target_reader);
        let uplink = relay_uplink(
            &mut client_reader,
            target_writer,
            uplink_prefix,
            None,
            observer,
        );
        tokio::pin!(uplink);
        let mut uplink_done;
        // End this scope only after the original downlink copy has drained.
        // Its client-writer borrow must end before the Close future exists.
        let deadline = {
            let downlink = relay_downlink_aligned(
                &mut target_reader,
                client_writer,
                observer,
                client_preferred_write_chunk,
            );
            tokio::pin!(downlink);
            let completed = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
                () = boundary.first_eof() => None,
                result = &mut uplink => { result?; Some(true) },
                result = &mut downlink => { result?; Some(false) },
                error = boundary.close_expired() => return Err(error),
            };
            let deadline = boundary.begin();
            uplink_done = completed == Some(true);
            if completed != Some(false) {
                let drain = async {
                    if uplink_done {
                        downlink.await
                    } else {
                        tokio::select! {
                            biased;
                            result = &mut downlink => result,
                            result = &mut uplink => {
                                result?;
                                uplink_done = true;
                                downlink.await
                            }
                        }
                    }
                };
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
                    result = tokio::time::timeout_at(deadline.into(), drain) => {
                        result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS downlink drain budget expired"))??;
                    }
                }
            }
            deadline
        };
        // Closing drives the real peer Close/WS EOF while uplink still
        // consumes previously read WS and Encryption buffers in order.
        let finish = async {
            if uplink_done {
                client_writer.shutdown().await?;
            } else {
                tokio::try_join!(&mut uplink, client_writer.shutdown())?;
            }
            Ok::<(), io::Error>(())
        };
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
            result = tokio::time::timeout_at(deadline.into(), finish) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS uplink drain and Close budget expired"))??;
            }
        }
        deadline
    };
    // The same absolute budget also covers the final target flush. The
    // carrier owner keeps that original budget through its retirement.
    tokio::select! {
        biased;
        () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
        result = tokio::time::timeout_at(deadline.into(), target_writer.flush()) => {
            result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS close budget expired"))??;
        }
    }
    Ok(AuthenticatedRelayTermination::EndOfStream)
}

/// Relays one established plaintext VLESS session to its target.
///
/// # Errors
/// Returns any directional transport I/O error during relay.
pub async fn relay_plain_async<IO: AsyncRead + AsyncWrite + Unpin>(
    client: ObservedAsyncIo<IO>,
    target: impl AsyncRead + AsyncWrite + Unpin,
    uplink_prefix: Vec<u8>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination> {
    let target = ObservedAsyncIo::target(target, observer);
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    Box::pin(relay_directions(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut target_writer,
        &uplink_prefix,
        None,
        None,
        cancellation,
        observer,
    ))
    .await
}

/// Relays one established ordinary-TLS VLESS session to its target. The
/// single rustls owner is shared by the two halves through tokio's `BiLock`
/// split; `close_timeout` is established once at the first directional close.
///
/// # Errors
/// Returns any TLS, target I/O, or directional close-timeout error.
pub async fn relay_tls_async(
    client: RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    boundary: TlsBoundaryObserver,
    target: impl AsyncRead + AsyncWrite + Unpin,
    uplink_prefix: Vec<u8>,
    close_timeout: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination> {
    let target = ObservedAsyncIo::target(target, observer);
    let client_preferred_write_chunk = crate::relay_read::payload_goal(&client);
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    Box::pin(relay_directions_aligned(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut target_writer,
        &uplink_prefix,
        Some(&boundary),
        Some(close_timeout),
        cancellation,
        observer,
        client_preferred_write_chunk,
    ))
    .await
}

/// Drives both directions with a biased external-cancellation arm. A
/// direction error ends the whole session (the sibling future is dropped,
/// equivalent to the sync sibling-stop + socket shutdown); the first
/// completed direction's real error is never relabelled by a later cancel.
///
/// # Errors
/// Returns the first directional I/O or close-timeout error encountered.
#[allow(
    clippy::too_many_arguments,
    reason = "Borrowed directional owners never escape the session"
)]
pub async fn relay_directions<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    tls_boundary: Option<&TlsBoundaryObserver>,
    close_timeout: Option<Duration>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    relay_directions_aligned(
        client_reader,
        client_writer,
        target_reader,
        target_writer,
        uplink_prefix,
        tls_boundary,
        close_timeout,
        cancellation,
        observer,
        None,
    )
    .await
}

/// Drives both directions with an optional aligned downlink read chunk size.
///
/// # Errors
/// Returns the first directional I/O or close-timeout error encountered.
#[allow(
    clippy::too_many_arguments,
    reason = "Borrowed directional owners never escape the session"
)]
pub async fn relay_directions_aligned<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    tls_boundary: Option<&TlsBoundaryObserver>,
    close_timeout: Option<Duration>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    client_preferred_write_chunk: Option<usize>,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    let uplink = relay_uplink(
        client_reader,
        target_writer,
        uplink_prefix,
        tls_boundary,
        observer,
    );
    let downlink = async {
        Box::pin(relay_downlink_aligned(
            target_reader,
            client_writer,
            observer,
            client_preferred_write_chunk,
        ))
        .await?;
        close_client_write(client_writer, close_timeout, observer).await
    };
    tokio::pin!(uplink);
    tokio::pin!(downlink);
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
        result = &mut uplink => if let Err(error) = result {
            Err(error)
        } else {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
                result = &mut downlink => {
                    result.map(|()| AuthenticatedRelayTermination::EndOfStream)
                }
            }
        },
        result = &mut downlink => if let Err(error) = result {
            Err(error)
        } else {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
                result = &mut uplink => {
                    result.map(|()| AuthenticatedRelayTermination::EndOfStream)
                }
            }
        },
    }
}

/// Races a VLESS relay future against session policy revocation (`kick_account`, expiry)
/// and stats active-connection closure (`DELETE /api/v1/connections/{id}`).
///
/// # Errors
/// Propagates any relay I/O error returned before revocation fires.
pub async fn relay_with_revocation<F>(
    revoke: crate::server_network::ServerTargetRevocationWatch,
    relay: F,
) -> io::Result<AuthenticatedRelayTermination>
where
    F: std::future::Future<Output = io::Result<AuthenticatedRelayTermination>>,
{
    if !revoke.is_active() {
        return relay.await;
    }
    tokio::select! {
        biased;
        () = revoke.wait_revoked() => Ok(AuthenticatedRelayTermination::Cancelled),
        res = relay => res,
    }
}

/// Client-to-target direction: every client read is counted exactly once
/// before its counted target write. A clean TLS EOF (`close_notify` seen by
/// rustls, delivered as `Ok(0)`) is counted; a TLS EOF without `close_notify`
/// keeps the missing-notify/truncated-record distinction via the shared
/// record-boundary tracker.
///
/// # Errors
/// Returns client read, target write/shutdown, or malformed TLS EOF errors.
pub async fn relay_uplink<CR, TW>(
    reader: &mut CR,
    writer: &mut TW,
    uplink_prefix: &[u8],
    tls_boundary: Option<&TlsBoundaryObserver>,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    if !uplink_prefix.is_empty() {
        // These application bytes were already read alongside the accepted
        // VLESS header. Account for them once before their target write.
        observer.application_bytes_read_add(uplink_prefix.len() as u64);
        writer.write_all(uplink_prefix).await?;
    }
    let mut buffer = vec![0_u8; RELAY_BUFFER_BYTES];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => {
                if tls_boundary.is_some() {
                    observer.close_notify_received();
                }
                writer.shutdown().await?;
                return Ok(());
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
                })?;
                observer.application_bytes_read_add(read as u64);
                writer.write_all(chunk).await?;
            }
            Err(error) => {
                if error.kind() == io::ErrorKind::UnexpectedEof
                    && let Some(boundary) = tls_boundary
                {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        if boundary.is_at_record_boundary() {
                            RawAsyncServerEof::MissingCloseNotify
                        } else {
                            RawAsyncServerEof::TruncatedRecord
                        },
                    ));
                }
                return Err(error);
            }
        }
    }
}

/// Target-to-client direction: each successful write count is retained even
/// if a later write, flush, or cancellation ends the session. Buffered TLS
/// output is flushed before waiting for more target input, including when
/// the target keeps its write direction open between responses.
///
/// # Errors
/// Returns target read, client write/flush, or write-zero errors.
pub async fn relay_downlink<TR, CW>(
    reader: &mut TR,
    writer: &mut CW,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    TR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
{
    relay_downlink_aligned(reader, writer, observer, None).await
}

/// Target-to-client direction with an optional aligned read chunk size for outer record framing.
///
/// # Errors
/// Returns target read, client write/flush, or write-zero errors.
pub async fn relay_downlink_aligned<TR, CW>(
    reader: &mut TR,
    writer: &mut CW,
    observer: &RawServerAsyncObserver,
    client_preferred_write_chunk: Option<usize>,
) -> io::Result<()>
where
    TR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
{
    let read_cap =
        weneed_platform_net::aligned_read_len(RELAY_BUFFER_BYTES, client_preferred_write_chunk);
    let mut buffer = vec![0_u8; read_cap];
    let mut reads = crate::relay_read::RelayRead::default();
    reads.align(client_preferred_write_chunk);
    loop {
        let read = reads.read(reader, &mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        let mut remaining = buffer.get(..read).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
        })?;
        while !remaining.is_empty() {
            let written = writer.write(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            observer.application_bytes_accepted_add(written as u64);
            remaining = remaining.get(written..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
            })?;
        }
        // AsyncWrite acceptance is not necessarily transport delivery.
        // Without this await, a TLS tail can remain buffered indefinitely
        // while both the client and target wait for the next request.
        writer.flush().await?;
    }
}

/// Client write-direction termination. Plaintext is a bare TCP FIN. TLS is
/// flush + one `close_notify` + FIN under the single close deadline that is
/// established only here and never refreshed.
///
/// # Errors
/// Returns shutdown I/O errors or a timeout error if `close_timeout` expires.
pub async fn close_client_write<CW>(
    writer: &mut CW,
    close_timeout: Option<Duration>,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    CW: AsyncWrite + Unpin,
{
    match close_timeout {
        None => {
            writer.shutdown().await?;
        }
        Some(timeout) => {
            let deadline = Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| io::Error::other("TLS close deadline overflow"))?;
            match tokio::time::timeout_at(deadline.into(), writer.shutdown()).await {
                Ok(result) => result?,
                Err(_elapsed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        RawAsyncServerDeadline("directional close"),
                    ));
                }
            }
            observer.close_notify_sent();
            observer.tcp_write_shutdown();
        }
    }
    Ok(())
}

/// Deterministic WS-only counterexamples. The production helper above stays
/// unchanged until its original failure has been executed and archived.
#[cfg(all(test, feature = "transport-ws"))]
#[path = "unit_tests/inline/raw_server_async_relay_ws_owned_drain_tests.rs"]
mod ws_owned_drain_tests;
