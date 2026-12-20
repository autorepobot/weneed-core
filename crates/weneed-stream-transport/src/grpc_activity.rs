// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Physical HTTP/2 read activity and one connection-level keepalive owner.
//!
//! Place the observer after TLS/REALITY authentication and before `h2`.
//! It observes framing boundaries; `h2` remains the protocol validator.

use std::fmt;
use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;
use tokio::time::Sleep;

/// The local endpoint's role determines whether incoming bytes have a preface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H2ReadRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2ReadSnapshot {
    pub last_read: Instant,
    pub generation: u64,
    pub completed_frames: u64,
}

#[derive(Debug)]
struct ReadState {
    snapshot: Mutex<H2ReadSnapshot>,
    changed: Arc<Notify>,
}

#[derive(Clone, Debug)]
pub struct H2ReadActivity(Arc<ReadState>);

impl H2ReadActivity {
    fn new() -> Self {
        Self(Arc::new(ReadState {
            snapshot: Mutex::new(H2ReadSnapshot {
                last_read: Instant::now(),
                generation: 0,
                completed_frames: 0,
            }),
            changed: Arc::new(Notify::new()),
        }))
    }

    pub fn snapshot(&self) -> H2ReadSnapshot {
        *self
            .0
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn complete(&self, frames: u64) {
        if frames == 0 {
            return;
        }
        {
            let mut snapshot = self
                .0
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            snapshot.last_read = Instant::now();
            snapshot.generation = snapshot.generation.wrapping_add(frames);
            snapshot.completed_frames = snapshot.completed_frames.saturating_add(frames);
        }
        self.0.changed.notify_waiters();
    }
}

/// Only a nine-byte frame header is retained. Payload bytes are never copied.
#[derive(Debug)]
struct FrameBoundary {
    preface_remaining: usize,
    header: [u8; 9],
    header_filled: usize,
    payload_remaining: usize,
}

impl FrameBoundary {
    fn new(role: H2ReadRole) -> Self {
        Self {
            preface_remaining: if role == H2ReadRole::Server { 24 } else { 0 },
            header: [0; 9],
            header_filled: 0,
            payload_remaining: 0,
        }
    }

    fn consume(&mut self, mut input: &[u8]) -> u64 {
        let skipped = self.preface_remaining.min(input.len());
        self.preface_remaining -= skipped;
        input = input.get(skipped..).unwrap_or(&[]);
        let mut completed = 0u64;
        while !input.is_empty() {
            if self.payload_remaining != 0 {
                let consumed = self.payload_remaining.min(input.len());
                self.payload_remaining -= consumed;
                input = input.get(consumed..).unwrap_or(&[]);
                if self.payload_remaining == 0 {
                    completed = completed.saturating_add(1);
                }
                continue;
            }
            let consumed = (9 - self.header_filled).min(input.len());
            if let (Some(dst), Some(src)) = (
                self.header
                    .get_mut(self.header_filled..self.header_filled + consumed),
                input.get(..consumed),
            ) {
                dst.copy_from_slice(src);
            }
            self.header_filled += consumed;
            input = input.get(consumed..).unwrap_or(&[]);
            if self.header_filled == 9 {
                self.payload_remaining = (usize::from(self.header[0]) << 16)
                    | (usize::from(self.header[1]) << 8)
                    | usize::from(self.header[2]);
                self.header_filled = 0;
                if self.payload_remaining == 0 {
                    completed = completed.saturating_add(1);
                }
            }
        }
        completed
    }
}

#[derive(Debug)]
pub struct H2ActivityIo<T> {
    io: T,
    frames: FrameBoundary,
    activity: H2ReadActivity,
}

impl<T> H2ActivityIo<T> {
    pub fn new(io: T, role: H2ReadRole) -> (Self, H2ReadActivity) {
        let activity = H2ReadActivity::new();
        (
            Self {
                io,
                frames: FrameBoundary::new(role),
                activity: activity.clone(),
            },
            activity,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for H2ActivityIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = output.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, output);
        let frames = this
            .frames
            .consume(output.filled().get(before..).unwrap_or(&[]));
        this.activity.complete(frames);
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for H2ActivityIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl<T: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for H2ActivityIo<T>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.io.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.io.preferred_write_chunk()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KeepaliveStats {
    pub pings_sent: u64,
    pub pings_acknowledged: u64,
    pub read_progress_frames: u64,
    pub health_timeouts: u64,
    pub retained_probe_checks: u64,
    pub dormant_periods: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeepaliveEvent {
    PingSent,
    PingAcknowledged,
    ReadProgress {
        frames: u64,
        had_pending_ping: bool,
    },
    /// The h2 PING slot is still occupied, so this health check reuses it.
    HealthCheckWithPendingPing,
    Dormant,
}

#[derive(Debug)]
pub enum KeepaliveError {
    H2(h2::Error),
    HealthTimeout,
    DeadlineOverflow,
}

impl fmt::Display for KeepaliveError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H2(error) => write!(output, "HTTP/2 keepalive failed: {error}"),
            Self::HealthTimeout => output.write_str(
                "HTTP/2 keepalive health deadline expired without a new complete inbound frame",
            ),
            Self::DeadlineOverflow => output.write_str("HTTP/2 keepalive deadline overflow"),
        }
    }
}

impl std::error::Error for KeepaliveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::H2(error) => Some(error),
            Self::HealthTimeout | Self::DeadlineOverflow => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct HealthCheck {
    deadline: Instant,
    next_check: Instant,
}

/// One owner per physical H2 connection; the existing connection driver must
/// continue being polled concurrently. Eligibility changes must repoll this
/// owner (client active RPC count / `PermitWithoutStream`; server always true).
///
/// Any new complete inbound frame ends the logical health check. It does not
/// acknowledge the physical PING. Until `poll_pong` yields a real ACK, h2's one
/// PING slot is retained and later idle checks reuse it rather than send again.
pub struct H2Keepalive {
    ping: h2::PingPong,
    activity: H2ReadActivity,
    notified: Pin<Box<OwnedNotified>>,
    interval: Option<Duration>,
    health_timeout: Duration,
    last_seen: H2ReadSnapshot,
    ping_pending: bool,
    check: Option<HealthCheck>,
    dormant: bool,
    failed: bool,
    timer: Pin<Box<Sleep>>,
    timer_at: Option<Instant>,
    stats: KeepaliveStats,
}

impl H2Keepalive {
    /// Times are already normalized by endpoint configuration. Short positive
    /// durations are intentionally accepted here for internal mechanism tests.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn new(
        ping: h2::PingPong,
        activity: H2ReadActivity,
        interval: Option<Duration>,
        health_timeout: Duration,
    ) -> io::Result<Self> {
        let now = Instant::now();
        if interval.is_some_and(|value| value.is_zero() || now.checked_add(value).is_none())
            || health_timeout.is_zero()
            || now.checked_add(health_timeout).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/2 keepalive requires finite positive normalized durations",
            ));
        }
        let last_seen = activity.snapshot();
        let notified = Box::pin(Arc::clone(&activity.0.changed).notified_owned());
        Ok(Self {
            ping,
            activity,
            notified,
            interval,
            health_timeout,
            last_seen,
            ping_pending: false,
            check: None,
            dormant: false,
            failed: false,
            timer: Box::pin(tokio::time::sleep_until(now.into())),
            timer_at: None,
            stats: KeepaliveStats::default(),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn stats(&self) -> KeepaliveStats {
        self.stats
    }

    /// Register before inspecting the shared generation, avoiding lost wakes
    /// if a frame arrives between notification registration and the snapshot.
    fn register_activity(&mut self, cx: &mut Context<'_>) {
        for _ in 0..2 {
            if self.notified.as_mut().poll(cx).is_pending() {
                return;
            }
            self.notified
                .set(Arc::clone(&self.activity.0.changed).notified_owned());
        }
        // Bound work even if another thread continuously supplies frames.
        cx.waker().wake_by_ref();
    }

    fn wait_until(&mut self, cx: &mut Context<'_>, at: Instant) {
        if self.timer_at != Some(at) {
            self.timer.as_mut().reset(at.into());
            self.timer_at = Some(at);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            // Time can pass between the caller's comparison and this poll.
            cx.waker().wake_by_ref();
        }
    }

    fn begin_check(
        &mut self,
        now: Instant,
        interval: Duration,
    ) -> Result<KeepaliveEvent, KeepaliveError> {
        let deadline = now
            .checked_add(self.health_timeout)
            .ok_or(KeepaliveError::DeadlineOverflow)?;
        let next_check = now
            .checked_add(interval.min(self.health_timeout))
            .ok_or(KeepaliveError::DeadlineOverflow)?;
        let event = if self.ping_pending {
            self.stats.retained_probe_checks = self.stats.retained_probe_checks.saturating_add(1);
            KeepaliveEvent::HealthCheckWithPendingPing
        } else {
            self.ping
                .send_ping(h2::Ping::opaque())
                .map_err(KeepaliveError::H2)?;
            self.ping_pending = true;
            self.stats.pings_sent = self.stats.pings_sent.saturating_add(1);
            KeepaliveEvent::PingSent
        };
        self.dormant = false;
        self.check = Some(HealthCheck {
            deadline,
            next_check,
        });
        Ok(event)
    }

    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        eligible: bool,
    ) -> Poll<Result<KeepaliveEvent, KeepaliveError>> {
        self.register_activity(cx);
        if self.ping_pending {
            match self.ping.poll_pong(cx) {
                Poll::Ready(Ok(_)) => {
                    self.ping_pending = false;
                    self.check = None;
                    self.stats.pings_acknowledged = self.stats.pings_acknowledged.saturating_add(1);
                    return Poll::Ready(Ok(KeepaliveEvent::PingAcknowledged));
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(KeepaliveError::H2(error)));
                }
                Poll::Pending => {}
            }
        }
        let observed = self.activity.snapshot();
        if observed.generation != self.last_seen.generation {
            let frames = observed.generation.wrapping_sub(self.last_seen.generation);
            self.last_seen = observed;
            self.check = None;
            self.stats.read_progress_frames =
                self.stats.read_progress_frames.saturating_add(frames);
            return Poll::Ready(Ok(KeepaliveEvent::ReadProgress {
                frames,
                had_pending_ping: self.ping_pending,
            }));
        }
        let Some(interval) = self.interval else {
            return Poll::Pending;
        };
        let now = Instant::now();
        if self.dormant {
            return if eligible {
                Poll::Ready(self.begin_check(now, interval))
            } else {
                Poll::Pending
            };
        }
        if let Some(check) = self.check {
            if now < check.next_check {
                self.wait_until(cx, check.next_check);
                return Poll::Pending;
            }
            if now >= check.deadline {
                self.stats.health_timeouts = self.stats.health_timeouts.saturating_add(1);
                return Poll::Ready(Err(KeepaliveError::HealthTimeout));
            }
            // Like grpc-go, a client becomes dormant at the next interval
            // check if its last RPC ended before the health deadline.
            if !eligible {
                self.check = None;
                self.dormant = true;
                self.stats.dormant_periods = self.stats.dormant_periods.saturating_add(1);
                return Poll::Ready(Ok(KeepaliveEvent::Dormant));
            }
            let next_check = now
                .checked_add(interval)
                .ok_or(KeepaliveError::DeadlineOverflow)?
                .min(check.deadline);
            self.check = Some(HealthCheck {
                next_check,
                ..check
            });
            self.wait_until(cx, next_check);
            return Poll::Pending;
        }
        let next_ping = self
            .last_seen
            .last_read
            .checked_add(interval)
            .ok_or(KeepaliveError::DeadlineOverflow)?;
        if now < next_ping {
            self.wait_until(cx, next_ping);
            return Poll::Pending;
        }
        if !eligible {
            self.dormant = true;
            self.stats.dormant_periods = self.stats.dormant_periods.saturating_add(1);
            return Poll::Ready(Ok(KeepaliveEvent::Dormant));
        }
        Poll::Ready(self.begin_check(now, interval))
    }

    pub fn poll_event(
        &mut self,
        cx: &mut Context<'_>,
        eligible: bool,
    ) -> Poll<Result<KeepaliveEvent, KeepaliveError>> {
        if self.failed {
            return Poll::Pending;
        }
        let result = self.poll_inner(cx, eligible);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const TEST_INTERVAL: Duration = Duration::from_millis(25);
    const TEST_HEALTH: Duration = Duration::from_millis(250);

    #[tokio::test]
    async fn real_socket_counts_complete_frames_only_and_never_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap());
        let accepted = listener.accept();
        let (peer, accepted) = tokio::join!(peer, accepted);
        let mut peer = peer.unwrap();
        let (mut io, activity) = H2ActivityIo::new(accepted.unwrap().0, H2ReadRole::Server);
        let initial = activity.snapshot();
        let mut buffer = [0u8; 64];

        peer.write_all(&PREFACE[..7]).await.unwrap();
        io.read_exact(&mut buffer[..7]).await.unwrap();
        peer.write_all(&PREFACE[7..]).await.unwrap();
        io.read_exact(&mut buffer[..17]).await.unwrap();
        assert_eq!(activity.snapshot(), initial);

        let header = [0, 0, 4, 0, 0, 0, 0, 0, 1];
        peer.write_all(&header[..4]).await.unwrap();
        io.read_exact(&mut buffer[..4]).await.unwrap();
        peer.write_all(&header[4..]).await.unwrap();
        io.read_exact(&mut buffer[..5]).await.unwrap();
        peer.write_all(b"abc").await.unwrap();
        io.read_exact(&mut buffer[..3]).await.unwrap();
        assert_eq!(activity.snapshot(), initial);
        peer.write_all(b"d").await.unwrap();
        io.read_exact(&mut buffer[..1]).await.unwrap();
        assert_eq!(activity.snapshot().completed_frames, 1);

        // Empty SETTINGS ACK completes at byte nine, with no payload read.
        peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
        io.read_exact(&mut buffer[..9]).await.unwrap();
        let after_frames = activity.snapshot();
        assert_eq!(after_frames.completed_frames, 2);
        assert_eq!(after_frames.generation, 2);
        io.write_all(b"outbound bytes").await.unwrap();
        io.flush().await.unwrap();
        peer.read_exact(&mut buffer[..14]).await.unwrap();
        assert_eq!(activity.snapshot(), after_frames);

        peer.write_all(&header[..8]).await.unwrap();
        io.read_exact(&mut buffer[..8]).await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(io.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(activity.snapshot(), after_frames);
    }

    async fn frame(socket: &mut TcpStream) -> io::Result<Option<(u8, u8, Vec<u8>)>> {
        let mut header = [0u8; 9];
        if socket.read(&mut header[..1]).await? == 0 {
            return Ok(None);
        }
        socket.read_exact(&mut header[1..]).await?;
        let length =
            (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
        if length > 16 * 1024 {
            return Err(io::Error::other("controlled test frame exceeds limit"));
        }
        let mut payload = vec![0u8; length];
        socket.read_exact(&mut payload).await?;
        Ok(Some((header[3], header[4], payload)))
    }

    async fn send_settings(socket: &mut TcpStream) -> io::Result<()> {
        socket.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await
    }

    async fn send_ack(socket: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
        assert_eq!(payload.len(), 8);
        socket.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0]).await?;
        socket.write_all(payload).await
    }

    async fn controlled_peer(listener: TcpListener, acknowledge: bool) -> usize {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut preface = [0u8; 24];
        socket.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, PREFACE);
        send_settings(&mut socket).await.unwrap();
        let mut pings = 0;
        while let Some((kind, flags, payload)) = frame(&mut socket).await.unwrap() {
            if kind != 6 || flags & 1 != 0 {
                continue;
            }
            pings += 1;
            if pings == 1 {
                // This is real inbound progress, deliberately not a PING ACK.
                send_settings(&mut socket).await.unwrap();
                if acknowledge {
                    tokio::time::sleep(TEST_INTERVAL * 3).await;
                    send_ack(&mut socket, &payload).await.unwrap();
                }
            } else if acknowledge {
                send_ack(&mut socket, &payload).await.unwrap();
            }
        }
        pings
    }

    async fn keepalive_client(address: std::net::SocketAddr, acknowledge: bool) -> KeepaliveStats {
        let socket = TcpStream::connect(address).await.unwrap();
        socket.set_nodelay(true).unwrap();
        let (io, activity) = H2ActivityIo::new(socket, H2ReadRole::Client);
        let (sender, mut connection) = h2::client::handshake(io).await.unwrap();
        let ping = connection.ping_pong().unwrap();
        let mut keepalive =
            H2Keepalive::new(ping, activity, Some(TEST_INTERVAL), TEST_HEALTH).unwrap();
        {
            let observe = async {
                let mut progress_while_pending = false;
                loop {
                    match poll_fn(|cx| keepalive.poll_event(cx, true)).await {
                        Ok(KeepaliveEvent::ReadProgress {
                            had_pending_ping: true,
                            ..
                        }) => progress_while_pending = true,
                        Ok(KeepaliveEvent::PingAcknowledged)
                            if acknowledge && keepalive.stats().pings_acknowledged == 2 =>
                        {
                            assert!(progress_while_pending);
                            break;
                        }
                        Err(KeepaliveError::HealthTimeout) if !acknowledge => {
                            assert!(progress_while_pending);
                            break;
                        }
                        Err(error) => panic!("unexpected keepalive error: {error}"),
                        Ok(_) => {}
                    }
                }
            };
            tokio::pin!(observe);
            tokio::select! {
                result = &mut connection => panic!("HTTP/2 driver ended before observation: {result:?}"),
                () = &mut observe => {},
            }
        }
        drop(sender);
        drop(connection);
        keepalive.stats()
    }

    #[tokio::test]
    async fn real_h2_non_ack_progress_reuses_pending_ping_then_quiet_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stats, wire_pings) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                keepalive_client(address, false),
                controlled_peer(listener, false)
            )
        })
        .await
        .unwrap();
        assert_eq!(wire_pings, 1);
        assert_eq!(stats.pings_sent, 1);
        assert_eq!(stats.pings_acknowledged, 0);
        assert!(stats.read_progress_frames >= 2);
        assert!(stats.retained_probe_checks >= 1);
        assert_eq!(stats.health_timeouts, 1);
    }

    #[tokio::test]
    async fn real_h2_ack_releases_ping_slot_after_non_ack_progress() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stats, wire_pings) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                keepalive_client(address, true),
                controlled_peer(listener, true)
            )
        })
        .await
        .unwrap();
        assert_eq!(wire_pings, 2);
        assert_eq!(stats.pings_sent, 2);
        assert_eq!(stats.pings_acknowledged, 2);
        assert!(stats.retained_probe_checks >= 1);
        assert_eq!(stats.health_timeouts, 0);
    }
}
