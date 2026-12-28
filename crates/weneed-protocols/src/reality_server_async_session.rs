// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One Reality task owns handshake, authenticated application or fallback.

use std::io::{self, Read};
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use weneed_reality_server_runtime::{
    AuthenticatedRelayTermination, DeadlineError, RealityServerDirectionLimit,
    RealityServerFallbackLimits, RuntimeError,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_session::RawSessionContext;
use crate::reality_server_async_app::{
    RealityApplicationContext, RealityApplicationError, RealityApplicationTermination,
    run_reality_application,
};
use crate::reality_server_async_handshake::{
    RealityAsyncFallbackPrefix, RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome,
    RealityFallbackAsyncHandoff, handshake_accepted,
};
use crate::reality_server_async_observe::RealityServerAsyncObserver;

pub async fn run_reality_session<R, D, S>(
    socket: tokio::net::TcpStream,
    service: Arc<VlessTcpService<R, D, S>>,
    mut context: RawSessionContext,
    handshake_context: RealityAsyncHandshakeContext,
    reality: RealityServerAsyncObserver,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if !context.configure_accepted_tcp(&socket, service.listener_tcp_no_delay()) {
        return;
    }
    let outcome = match handshake_accepted(socket, &[], context.accepted_at, handshake_context).await {
        Ok(outcome) => outcome,
        Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
            context.observer.handshakes_cancelled();
            return;
        }
        Err(error) => {
            context.observer.handshake_failure(error.to_string());
            return;
        }
    };
    match outcome {
        RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
            reality.started(false);
            // This boundary is outer TLS flush / fallback handoff, never VLESS header
            // completion. Application waiters remain in the independent active cap.
            context.permits.release_handshake();
            let application = RealityApplicationContext {
                bridge: context.bridge.clone(),
                observer: context.observer.clone(),
                peer: context.peer,
            };
            match Box::pin(run_reality_application(handoff, service, application)).await {
                Ok(
                    RealityApplicationTermination::Blocked
                    | RealityApplicationTermination::Relayed(
                        AuthenticatedRelayTermination::EndOfStream,
                    ),
                ) => {
                    reality.completed(false);
                }
                Ok(RealityApplicationTermination::Relayed(
                    AuthenticatedRelayTermination::Cancelled,
                )) => {
                    reality.cancelled(false);
                }
                Err(error) if error.is_cancellation() => reality.cancelled(false),
                Err(error) => {
                    if matches!(&error, RealityApplicationError::Relay(_)) {
                        context.observer.relay_failure(error.to_string());
                    } else {
                        context.observer.dispatch_failure(error.to_string());
                    }
                    reality.failed(false, &error.to_string());
                }
            }
        }
        RealityAsyncHandshakeOutcome::Fallback(handoff) => {
            Box::pin(run_observed_fallback_relay(handoff, &reality, || {
                context.permits.release_handshake();
            }))
            .await;
        }
    }
}

/// Only retained in-memory segments implement synchronous Read here. The
/// live suffix remains on the original Tokio socket, registered exactly once.
struct AsyncReplayPrefix(RealityAsyncFallbackPrefix);

impl AsyncRead for AsyncReplayPrefix {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = output.remaining().min(16 * 1024);
        if count == 0 {
            return Poll::Ready(Ok(()));
        }
        let count = self.0.read(output.initialize_unfilled_to(count))?;
        output.advance(count);
        Poll::Ready(Ok(()))
    }
}

/// Records `fallback_started`, runs `on_started` (typically releasing the
/// handshake permit so snapshots observing `handshakes == 0` always see
/// `fallback_started`), relays the fallback stream, and records the terminal
/// outcome (`completed`, `cancelled`, or `failed`) on `observer`.
pub async fn run_observed_fallback_relay<C, F>(
    handoff: RealityFallbackAsyncHandoff<C>,
    observer: &RealityServerAsyncObserver,
    on_started: F,
)
where
    C: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(),
{
    observer.started(true);
    on_started();
    match relay_fallback(handoff, observer).await {
        Ok(AuthenticatedRelayTermination::EndOfStream) => observer.completed(true),
        Ok(AuthenticatedRelayTermination::Cancelled) => observer.cancelled(true),
        Err(error) => observer.failed(true, &error.to_string()),
    }
}

/// Relays an unauthenticated Reality fallback connection bidirectionally with optional rate limits.
///
/// # Errors
/// Returns any client or target I/O error encountered during fallback relay.
pub async fn relay_fallback<C: AsyncRead + AsyncWrite + Unpin>(
    handoff: RealityFallbackAsyncHandoff<C>,
    observer: &RealityServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination> {
    let (client, target, prefix, cancellation, limits, _fallback_permit) =
        handoff.into_relay_parts();
    relay_fallback_io_with_limits(
        client,
        target,
        AsyncReplayPrefix(prefix),
        cancellation,
        observer,
        limits,
    )
    .await
}

/// Test-only entry forwarding directly to [`relay_fallback`].
///
/// # Errors
/// Returns any client or target I/O error encountered during fallback relay.
#[cfg(test)]
pub async fn relay_fallback_for_test<C: AsyncRead + AsyncWrite + Unpin>(
    handoff: RealityFallbackAsyncHandoff<C>,
    observer: &RealityServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination> {
    relay_fallback(handoff, observer).await
}

#[cfg(test)]
async fn relay_fallback_io<C, T, P>(
    client: C,
    target: T,
    prefix: P,
    cancellation: weneed_reality_server_flight::CancellationToken,
    observer: &RealityServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + Unpin,
{
    relay_fallback_io_with_limits(
        client,
        target,
        prefix,
        cancellation,
        observer,
        RealityServerFallbackLimits::default(),
    )
    .await
}

/// Monotonic refreshing idle bound for draining `target -> client` after the
/// fallback client sends TCP FIN (clean EOF). Each chunk forwarded from `target`
/// toward `client` refreshes the timer so legitimate half-closed downloads are
/// never truncated, while silent half-open `dest` servers are reclaimed after
/// 3 seconds of inactivity.
pub const FALLBACK_POST_CLIENT_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Monotonic bidirectional idle timeout for unauthenticated REALITY `dest`
/// fallback relays. Any byte transferred in either direction refreshes the timer;
/// completely silent connections are closed after 120 seconds to reclaim active
/// listener slots without deviating from mainstream HTTPS/H2 keep-alive lifespans.
pub const FALLBACK_BIDIRECTIONAL_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Bounded grace window for issuing a clean TCP write-side `shutdown()` (FIN)
/// when a REALITY fallback idle or post-EOF timer expires, avoiding abrupt RST
/// drops while ensuring slow/unresponsive peers cannot stall teardown.
pub const FALLBACK_TIMEOUT_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);

struct FallbackIdleTracker {
    started_at: tokio::time::Instant,
    last_activity: std::sync::Mutex<tokio::time::Instant>,
}

impl FallbackIdleTracker {
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            started_at: now,
            last_activity: std::sync::Mutex::new(now),
        }
    }

    fn touch(&self) {
        let mut guard = self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = tokio::time::Instant::now();
    }

    async fn wait_idle(&self, timeout: Duration) {
        self.wait_idle_since(self.started_at, timeout).await;
    }

    async fn wait_idle_since(&self, floor: tokio::time::Instant, timeout: Duration) {
        loop {
            let anchor = {
                let guard = self
                    .last_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (*guard).max(floor)
            };
            tokio::time::sleep_until(anchor + timeout).await;
            let latest = {
                let guard = self
                    .last_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (*guard).max(floor)
            };
            if tokio::time::Instant::now() >= latest + timeout {
                return;
            }
        }
    }
}

enum RealityFallbackExit {
    Done(io::Result<AuthenticatedRelayTermination>),
    PostClientEofTimeout,
    BidirectionalIdleTimeout,
}

// One shared transfer body lets deterministic bounded endpoints exercise the
// actual partial-I/O and cancellation path used after the socket handoff.
async fn relay_fallback_io_with_limits<C, T, P>(
    client: C,
    target: T,
    prefix: P,
    cancellation: weneed_reality_server_flight::CancellationToken,
    observer: &RealityServerAsyncObserver,
    limits: RealityServerFallbackLimits,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + Unpin,
{
    relay_fallback_io_with_limits_and_timeouts(
        client,
        target,
        prefix,
        cancellation,
        observer,
        limits,
        FALLBACK_POST_CLIENT_EOF_DRAIN_TIMEOUT,
        FALLBACK_BIDIRECTIONAL_IDLE_TIMEOUT,
    )
    .await
}

#[cfg(test)]
async fn relay_fallback_io_with_limits_and_drain_timeout<C, T, P>(
    client: C,
    target: T,
    prefix: P,
    cancellation: weneed_reality_server_flight::CancellationToken,
    observer: &RealityServerAsyncObserver,
    limits: RealityServerFallbackLimits,
    post_client_eof_drain_timeout: Duration,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + Unpin,
{
    relay_fallback_io_with_limits_and_timeouts(
        client,
        target,
        prefix,
        cancellation,
        observer,
        limits,
        post_client_eof_drain_timeout,
        FALLBACK_BIDIRECTIONAL_IDLE_TIMEOUT,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Explicit timeout parameters let deterministic tests exercise both post-EOF drain and bidirectional idle bounds"
)]
async fn relay_fallback_io_with_limits_and_timeouts<C, T, P>(
    client: C,
    target: T,
    prefix: P,
    cancellation: weneed_reality_server_flight::CancellationToken,
    observer: &RealityServerAsyncObserver,
    limits: RealityServerFallbackLimits,
    post_client_eof_drain_timeout: Duration,
    bidirectional_idle_timeout: Duration,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + Unpin,
{
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (target_reader, mut target_writer) = tokio::io::split(target);
    let mut target_reader = prefix.chain(target_reader);
    let idle = FallbackIdleTracker::new();
    let exit = {
        let transfer = async {
            let c2t = copy_fallback_direction_with_limit(
                &mut client_reader,
                &mut target_writer,
                observer,
                false,
                limits.upload,
                Some(&idle),
            );
            let t2c = copy_fallback_direction_with_limit(
                &mut target_reader,
                &mut client_writer,
                observer,
                true,
                limits.download,
                Some(&idle),
            );
            tokio::pin!(c2t);
            tokio::pin!(t2c);
            tokio::select! {
                c2t_res = &mut c2t => {
                    if let Err(err) = c2t_res {
                        return RealityFallbackExit::Done(Err(err));
                    }
                    let client_eof_at = tokio::time::Instant::now();
                    tokio::select! {
                        biased;
                        t2c_res = &mut t2c => {
                            RealityFallbackExit::Done(
                                t2c_res.map(|()| AuthenticatedRelayTermination::EndOfStream),
                            )
                        }
                        () = idle.wait_idle_since(client_eof_at, post_client_eof_drain_timeout) => {
                            RealityFallbackExit::PostClientEofTimeout
                        }
                    }
                }
                t2c_res = &mut t2c => {
                    if let Err(err) = t2c_res {
                        return RealityFallbackExit::Done(Err(err));
                    }
                    RealityFallbackExit::Done(
                        c2t.await.map(|()| AuthenticatedRelayTermination::EndOfStream),
                    )
                }
            }
        };
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                RealityFallbackExit::Done(Ok(AuthenticatedRelayTermination::Cancelled))
            }
            outcome = transfer => outcome,
            () = idle.wait_idle(bidirectional_idle_timeout) => {
                RealityFallbackExit::BidirectionalIdleTimeout
            }
        }
    };

    match exit {
        RealityFallbackExit::Done(result) => result,
        RealityFallbackExit::PostClientEofTimeout => {
            // `c2t` already shut down `target_writer` on client EOF; issue a bounded
            // TCP FIN toward the client so teardown closes cleanly instead of RST.
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
                outcome = tokio::time::timeout(
                    FALLBACK_TIMEOUT_SHUTDOWN_GRACE,
                    client_writer.shutdown(),
                ) => match outcome {
                    Ok(Ok(()) | Err(_)) | Err(_) => Ok(AuthenticatedRelayTermination::EndOfStream),
                },
            }
        }
        RealityFallbackExit::BidirectionalIdleTimeout => {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
                outcome = tokio::time::timeout(FALLBACK_TIMEOUT_SHUTDOWN_GRACE, async {
                    let (_client_res, _target_res) =
                        tokio::join!(client_writer.shutdown(), target_writer.shutdown());
                }) => match outcome {
                    Ok(()) | Err(_) => Ok(AuthenticatedRelayTermination::EndOfStream),
                },
            }
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/reality_server_async_fallback_tests.rs"]
mod tests;

const FALLBACK_TOKEN_NANOS_PER_BYTE: u128 = 1_000_000_000;

struct FallbackRateLimiter {
    after_bytes: u64,
    bytes_per_sec: u64,
    burst_bytes: u64,
    forwarded: u64,
    tokens_nanos: u128,
    last_refill: Option<Instant>,
}

impl FallbackRateLimiter {
    fn new(limit: RealityServerDirectionLimit) -> Self {
        Self {
            after_bytes: limit.after_bytes,
            bytes_per_sec: limit.bytes_per_sec.max(1),
            burst_bytes: limit.burst_bytes.max(limit.bytes_per_sec).max(1),
            forwarded: 0,
            tokens_nanos: 0,
            last_refill: None,
        }
    }

    async fn next_write_budget(&mut self, remaining: usize) -> usize {
        if self.forwarded < self.after_bytes {
            return usize::try_from(self.after_bytes - self.forwarded)
                .unwrap_or(usize::MAX)
                .min(remaining);
        }
        let max_tokens = u128::from(self.burst_bytes).saturating_mul(FALLBACK_TOKEN_NANOS_PER_BYTE);
        let rate = u128::from(self.bytes_per_sec);
        loop {
            let now = Instant::now();
            match self.last_refill {
                None => {
                    self.last_refill = Some(now);
                    self.tokens_nanos = max_tokens;
                }
                Some(prev) => {
                    let elapsed_ns = now.saturating_duration_since(prev).as_nanos();
                    self.tokens_nanos = self
                        .tokens_nanos
                        .saturating_add(elapsed_ns.saturating_mul(rate))
                        .min(max_tokens);
                    self.last_refill = Some(now);
                }
            }
            let available_bytes = self.tokens_nanos / FALLBACK_TOKEN_NANOS_PER_BYTE;
            if available_bytes >= 1 {
                let allowed = usize::try_from(available_bytes).unwrap_or(usize::MAX);
                return allowed.max(1).min(remaining);
            }
            let remaining_nanos = u128::try_from(remaining)
                .unwrap_or(u128::MAX)
                .saturating_mul(FALLBACK_TOKEN_NANOS_PER_BYTE);
            let slice_nanos = rate
                .saturating_mul(FALLBACK_TOKEN_NANOS_PER_BYTE / 20)
                .max(FALLBACK_TOKEN_NANOS_PER_BYTE);
            let target_nanos = remaining_nanos.min(slice_nanos).min(max_tokens);
            let needed_nanos = target_nanos
                .saturating_sub(self.tokens_nanos)
                .max(FALLBACK_TOKEN_NANOS_PER_BYTE.saturating_sub(self.tokens_nanos));
            let wait_ns = needed_nanos.div_ceil(rate).max(1_000_000);
            let wait = Duration::from_nanos(u64::try_from(wait_ns).unwrap_or(u64::MAX));
            tokio::time::sleep(wait).await;
        }
    }

    fn record_written(&mut self, written: usize) {
        let was_below = self.forwarded < self.after_bytes;
        let written_u64 = u64::try_from(written).unwrap_or(u64::MAX);
        self.forwarded = self.forwarded.saturating_add(written_u64);
        if !was_below {
            let cost = u128::from(written_u64).saturating_mul(FALLBACK_TOKEN_NANOS_PER_BYTE);
            self.tokens_nanos = self.tokens_nanos.saturating_sub(cost);
        }
    }
}

#[cfg(test)]
async fn copy_fallback_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    observer: &RealityServerAsyncObserver,
    downlink: bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    Box::pin(copy_fallback_direction_with_limit(
        reader, writer, observer, downlink, None, None,
    ))
    .await
}

async fn copy_fallback_direction_with_limit<R, W>(
    reader: &mut R,
    writer: &mut W,
    observer: &RealityServerAsyncObserver,
    downlink: bool,
    limit: Option<RealityServerDirectionLimit>,
    idle: Option<&FallbackIdleTracker>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut limiter = limit.map(FallbackRateLimiter::new);
    let mut batches = 0;
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.flush().await?;
            writer.shutdown().await?;
            return Ok(());
        }
        if let Some(tracker) = idle {
            tracker.touch();
        }
        let mut offset = 0;
        while offset < read {
            let chunk_end = if let Some(ref mut l) = limiter {
                offset + l.next_write_budget(read - offset).await
            } else {
                read
            };
            let slice = buffer.get(offset..chunk_end).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "fallback write slice out of bounds")
            })?;
            let written = writer.write(slice).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if let Some(tracker) = idle {
                tracker.touch();
            }
            if let Some(ref mut l) = limiter {
                l.record_written(written);
            }
            offset += written;
            observer.fallback_bytes_accepted(downlink, written);
        }
        writer.flush().await?;
        batches += 1;
        if batches == 16 {
            batches = 0;
            tokio::task::yield_now().await;
        }
    }
}
