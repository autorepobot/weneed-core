// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, VecDeque};
use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior};
use weneed_reality_server_flight::CancellationToken;

use super::codec::{self, Control, SegmentBody};
use super::{LeasedUdp, MAX_UDP_DATAGRAM, Options, Packet};

pub(super) const RX_WINDOW: u32 = 128;
const KEEPALIVE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);
const DRAIN: Duration = Duration::from_secs(15);
const TERMINATE_PERIOD: Duration = Duration::from_millis(250);
const TERMINATE_WAIT: Duration = Duration::from_secs(8);
const TERMINATE_LINGER: Duration = Duration::from_millis(1250);

pub enum PacketIo {
    Dialed(LeasedUdp),
    #[cfg(feature = "udp-relay")]
    Detour {
        reader: tokio::sync::Mutex<crate::udp_hooks::UdpReader>,
        writer: tokio::sync::Mutex<crate::udp_hooks::UdpWriter>,
        authority: crate::NetworkAuthority,
        lease: crate::PathLease,
        _stream: Option<weneed_platform_net::connection_budget::StreamPermit>,
    },
    Accepted {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        packets: mpsc::Receiver<Packet>,
    },
}

impl PacketIo {
    async fn recv(&mut self, options: &Options, buffer: &mut [u8]) -> io::Result<Option<Packet>> {
        match self {
            Self::Dialed(udp) => {
                let len = udp.recv(buffer).await?;
                Ok(buffer
                    .get_mut(..len)
                    .and_then(|wire| options.codec.decode(wire)))
            }
            #[cfg(feature = "udp-relay")]
            Self::Detour {
                reader,
                authority,
                lease,
                ..
            } => {
                authority
                    .with_path_lease_admission(lease, || ())
                    .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
                let mut pkt = reader.lock().await.recv().await.map_err(|_| {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "detour mKCP UDP closed")
                })?;
                Ok(options.codec.decode(&mut pkt))
            }
            Self::Accepted { packets, .. } => match packets.recv().await {
                Some(packet) => Ok(Some(packet)),
                None => Err(io::ErrorKind::ConnectionAborted.into()),
            },
        }
    }

    async fn send(&self, options: &Options, segment: Vec<u8>) -> io::Result<()> {
        let wire = options.codec.seal(segment)?;
        match self {
            Self::Dialed(udp) => {
                let sent = udp.send(&wire).await?;
                if sent != wire.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            #[cfg(feature = "udp-relay")]
            Self::Detour {
                writer,
                authority,
                lease,
                ..
            } => {
                authority
                    .with_path_lease_admission(lease, || ())
                    .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
                writer.lock().await.send(&wire).await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "detour mKCP UDP send failed")
                })?;
            }
            Self::Accepted { socket, peer, .. } => {
                let sent = socket.send_to(&wire, *peer).await?;
                if sent != wire.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
        }
        Ok(())
    }
}

/// A bounded byte stream. Closing the write side initiates the mKCP
/// full-close exchange once the locally accepted bytes have been acknowledged.
pub struct Stream {
    pipe: DuplexStream,
    shared: Arc<StreamSignals>,
}

impl weneed_platform_net::RecordPlaintextBudget for Stream {}

#[derive(Default)]
struct StreamSignals {
    peer_close: CancellationToken,
    write_gate: Mutex<WriteGate>,
}

#[derive(Default)]
struct WriteGate {
    peer_closed: bool,
    blocked_writer: Option<Waker>,
    failure: Option<MkcpDriverFailure>,
}

impl StreamSignals {
    fn close_peer_write(&self) {
        let waker = {
            let mut gate = self
                .write_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gate.peer_closed = true;
            gate.blocked_writer.take()
        };
        self.peer_close.cancel();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[derive(Debug)]
struct PeerWriteClosed;

impl std::fmt::Display for PeerWriteClosed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("mKCP peer closed application writes")
    }
}

impl std::error::Error for PeerWriteClosed {}

pub fn is_peer_write_closed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<PeerWriteClosed>)
}

/// First cause retained from the driver's actual I/O or timer result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MkcpDriverFailure {
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
}

impl MkcpDriverFailure {
    fn from_io(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
        }
    }

    fn io_error(self) -> io::Error {
        let error = self.raw_os_error.map_or_else(
            || io::Error::new(self.kind, "mKCP transport ended"),
            io::Error::from_raw_os_error,
        );
        // The driver has exited. No later IO can retry this operation.
        weneed_platform_net::buffered_write::terminal_io_error(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverEnd {
    PeerTerminated,
    LocalUnconfirmed,
    Cancelled,
    PathRevoked,
    Failed(MkcpDriverFailure),
}

impl Stream {
    #[must_use]
    pub fn peer_close(&self) -> CancellationToken {
        self.shared.peer_close.clone()
    }

    fn terminal_error(&self) -> io::Result<()> {
        self.shared
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .failure
            .map_or(Ok(()), |failure| Err(failure.io_error()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = output.remaining();
        ready!(Pin::new(&mut self.pipe).poll_read(cx, output))?;
        Poll::Ready(if remaining > 0 && output.remaining() == remaining {
            self.terminal_error()
        } else {
            Ok(())
        })
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        // Publish peer close and admit one pipe write under the same lock.
        // A writer pending on a full pipe must also wake if the driver stops reading it.
        let mut gate = this
            .shared
            .write_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(failure) = gate.failure {
            return Poll::Ready(Err(failure.io_error()));
        }
        if gate.peer_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                PeerWriteClosed,
            )));
        }
        let sent = Pin::new(&mut this.pipe).poll_write(cx, bytes);
        if sent.is_pending() {
            gate.blocked_writer = Some(cx.waker().clone());
        } else {
            gate.blocked_writer = None;
        }
        sent
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.terminal_error()?;
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.terminal_error()?;
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

/// Boxed mKCP background driver future returned by [`prepare_dial`] and [`prepare_dial_detour`].
pub type BoxedDriver = Pin<Box<dyn Future<Output = DriverEnd> + Send + 'static>>;

/// Prepares an mKCP stream and its unspawned driver over a TUN UDP detour.
///
/// The caller may drive the returned [`BoxedDriver`] inline during an upper-layer
/// handshake (such as TLS) and drop it synchronously on failure without spawning
/// a background task into [`super::client::ClientDriverHandle`], then hand it to
/// [`super::client::ClientDriverHandle::spawn`] once the handshake succeeds.
///
/// # Errors
/// Returns an error if generating the conversation ID fails.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "Public detour dial preparation accepts explicit TUN UDP halves, admission authority, and options"
)]
pub fn prepare_dial_detour(
    reader: crate::udp_hooks::UdpReader,
    writer: crate::udp_hooks::UdpWriter,
    authority: crate::NetworkAuthority,
    lease: crate::PathLease,
    stream: Option<weneed_platform_net::connection_budget::StreamPermit>,
    options: Options,
    cancel: CancellationToken,
) -> io::Result<(Stream, BoxedDriver)> {
    let mut conv = [0; 2];
    aws_lc_rs::rand::fill(&mut conv).map_err(io::Error::other)?;
    let lease_cancel = lease.cancellation_token();
    let (stream, driver) = accept(
        PacketIo::Detour {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
            authority,
            lease,
            _stream: stream,
        },
        options,
        u16::from_be_bytes(conv),
        cancel,
        Some(lease_cancel),
    );
    Ok((stream, Box::pin(driver)))
}

/// Dials an mKCP stream over a TUN UDP detour and spawns its bounded driver task.
///
/// # Errors
/// Returns an error if generating the conversation ID or spawning the client driver fails.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "Public detour dial entrypoint accepts explicit TUN UDP halves, admission authority, and driver owner"
)]
pub fn dial_detour(
    reader: crate::udp_hooks::UdpReader,
    writer: crate::udp_hooks::UdpWriter,
    authority: crate::NetworkAuthority,
    lease: crate::PathLease,
    stream: Option<weneed_platform_net::connection_budget::StreamPermit>,
    options: Options,
    cancel: CancellationToken,
    owner: &super::client::ClientDriverHandle,
) -> io::Result<Stream> {
    let (stream, driver) =
        prepare_dial_detour(reader, writer, authority, lease, stream, options, cancel)?;
    owner.spawn(driver)?;
    Ok(stream)
}

/// Prepares an mKCP stream and its unspawned driver over a leased UDP socket.
///
/// # Errors
/// Returns an error if generating the conversation ID fails.
pub fn prepare_dial(
    udp: LeasedUdp,
    options: Options,
    cancel: CancellationToken,
) -> io::Result<(Stream, BoxedDriver)> {
    let mut conv = [0; 2];
    aws_lc_rs::rand::fill(&mut conv).map_err(io::Error::other)?;
    let lease_cancel = udp.lease.cancellation_token();
    let (stream, driver) = accept(
        PacketIo::Dialed(udp),
        options,
        u16::from_be_bytes(conv),
        cancel,
        Some(lease_cancel),
    );
    Ok((stream, Box::pin(driver)))
}

/// Dials an mKCP stream over a leased UDP socket and spawns its bounded driver task.
///
/// # Errors
/// Returns an error if generating the conversation ID or spawning the client driver fails.
pub fn dial(
    udp: LeasedUdp,
    options: Options,
    cancel: CancellationToken,
    owner: &super::client::ClientDriverHandle,
) -> io::Result<Stream> {
    let (stream, driver) = prepare_dial(udp, options, cancel)?;
    owner.spawn(driver)?;
    Ok(stream)
}

fn classify_run_error(
    error: &io::Error,
    cancel: &CancellationToken,
    lease_cancel: Option<&CancellationToken>,
) -> DriverEnd {
    if cancel.is_cancelled() {
        return DriverEnd::Cancelled;
    }
    if let Some(admission) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<crate::NetworkAdmissionError>())
    {
        return match admission {
            crate::NetworkAdmissionError::Stopped => DriverEnd::Cancelled,
            _ => DriverEnd::PathRevoked,
        };
    }
    if lease_cancel.is_some_and(CancellationToken::is_cancelled) {
        return DriverEnd::PathRevoked;
    }
    DriverEnd::Failed(MkcpDriverFailure::from_io(error))
}

pub fn accept(
    mut udp: PacketIo,
    options: Options,
    conv: u16,
    cancel: CancellationToken,
    lease_cancel: Option<CancellationToken>,
) -> (Stream, impl Future<Output = DriverEnd> + Send + 'static) {
    let (pipe, mut transport) = tokio::io::duplex(options.pipe_capacity);
    let shared = Arc::new(StreamSignals::default());
    let stream = Stream {
        pipe,
        shared: Arc::clone(&shared),
    };
    let driver = async move {
        // Keep the socket and pipe inside this future until its recorded end.
        let lease_cancel_check = lease_cancel.clone();
        let end = tokio::select! {
            biased;
            () = cancel.cancelled() => DriverEnd::Cancelled,
            () = optional_cancel(lease_cancel) => DriverEnd::PathRevoked,
            result = run(&mut udp, &options, conv, &mut transport, &shared) => match result {
                Ok(end) => end,
                Err(error) => classify_run_error(&error, &cancel, lease_cancel_check.as_ref()),
            },
        };
        let failure = match end {
            DriverEnd::Cancelled => Some(io::ErrorKind::Interrupted),
            DriverEnd::PathRevoked => Some(io::ErrorKind::ConnectionAborted),
            _ => None,
        };
        let failure = if let DriverEnd::Failed(failure) = end {
            Some(failure)
        } else {
            failure.map(|kind| MkcpDriverFailure {
                kind,
                raw_os_error: None,
            })
        };
        if let Some(failure) = failure {
            shared
                .write_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .failure = Some(failure);
        }
        end
    };
    (stream, driver)
}

async fn optional_cancel(token: Option<CancellationToken>) {
    if let Some(token) = token {
        token.cancelled().await;
    } else {
        pending::<()>().await;
    }
}

struct Outgoing {
    number: u32,
    bytes: Bytes,
    queued_at: Instant,
    sent_at: Option<Instant>,
    due: Instant,
    retried: bool,
}

#[derive(Clone, Copy)]
struct PeerTerminate {
    at: Instant,
    end: u32,
}

struct Session {
    conv: u16,
    start: Instant,
    outgoing: VecDeque<Outgoing>,
    incoming: HashMap<u32, Bytes>,
    send_next: u32,
    sent_limit: u32,
    recv_next: u32,
    peer_limit: u32,
    peer_next: u32,
    ack_dirty: bool,
    ack_stamp: u32,
    last_rx: Instant,
    next_ping: Instant,
    min_rto: Duration,
    rto: Duration,
    smoothed_rtt: Option<Duration>,
    rtt_deviation: Duration,
    local_eof: Option<Instant>,
    peer_close: Option<Instant>,
    peer_terminate: Option<PeerTerminate>,
    termination: Option<Instant>,
    next_term: Instant,
    announced_local_close: bool,
    control_window: u32,
}

impl Session {
    fn new(conv: u16, tti: Duration, tx_in_flight: u32) -> Self {
        let now = Instant::now();
        let min_rto = (tti * 2).max(Duration::from_millis(80));
        Self {
            conv,
            start: now,
            outgoing: VecDeque::new(),
            incoming: HashMap::new(),
            send_next: 0,
            sent_limit: 0,
            recv_next: 0,
            peer_limit: 32,
            peer_next: 0,
            ack_dirty: false,
            ack_stamp: 0,
            last_rx: now,
            next_ping: now + KEEPALIVE,
            min_rto,
            rto: min_rto.max(Duration::from_millis(100)),
            smoothed_rtt: None,
            rtt_deviation: Duration::ZERO,
            local_eof: None,
            peer_close: None,
            peer_terminate: None,
            termination: None,
            next_term: now,
            announced_local_close: false,
            control_window: tx_in_flight.max(8),
        }
    }

    fn push(&mut self, bytes: &[u8], now: Instant) {
        self.outgoing.push_back(Outgoing {
            number: self.send_next,
            bytes: Bytes::copy_from_slice(bytes),
            queued_at: now,
            sent_at: None,
            due: now,
            retried: false,
        });
        self.send_next = self.send_next.wrapping_add(1);
    }

    fn packet(&mut self, packet: Packet, now: Instant, rx_window: u32) -> bool {
        if packet.conversation != self.conv {
            return false;
        }
        let was_open = self.peer_close.is_none();
        self.last_rx = now;
        for segment in packet.into_segments() {
            if segment.close {
                self.peer_announced(now);
            }
            match segment.body {
                SegmentBody::Data {
                    stamp,
                    number,
                    payload,
                    ..
                } => {
                    if number.wrapping_sub(self.recv_next) < rx_window
                        && self
                            .peer_terminate
                            .is_none_or(|term| before(number, term.end))
                    {
                        self.incoming.entry(number).or_insert(payload);
                    }
                    // Repeat the ACK for duplicates and advertise the window
                    // when a sender probes its upper edge.
                    self.ack_stamp = stamp;
                    self.ack_dirty = true;
                }
                SegmentBody::Ack {
                    window,
                    next,
                    stamp,
                    numbers,
                } => {
                    if let Some(elapsed) = self.acknowledge(next, &numbers, stamp, now) {
                        self.update_rto(elapsed);
                    }
                    if !before(window, next)
                        && before(self.peer_limit, window)
                        && !before(self.sent_limit, next)
                    {
                        self.peer_limit = window;
                    }
                }
                SegmentBody::Control {
                    command,
                    first_unacknowledged,
                    next,
                } => {
                    self.acknowledge(next, &[], 0, now);
                    match command {
                        Control::Ping => self.ack_dirty = true,
                        Control::Terminate => {
                            self.peer_announced(now);
                            self.peer_terminate.get_or_insert(PeerTerminate {
                                at: now,
                                end: first_unacknowledged,
                            });
                            self.ack_dirty = true;
                        }
                    }
                }
            }
        }
        was_open && self.peer_close.is_some()
    }

    fn peer_announced(&mut self, now: Instant) {
        if self.peer_close.is_none() {
            self.peer_close = Some(now);
            // Bytes still in the pipe or in unsent slots never acquire a wire number
            // after the notice. Already submitted DATA can still be acknowledged.
            self.outgoing.retain(|packet| packet.sent_at.is_some());
            self.send_next = self.sent_limit;
        }
    }

    fn peer_delivery_complete(&self) -> bool {
        self.peer_terminate
            .is_some_and(|term| self.incoming.is_empty() && !before(self.recv_next, term.end))
    }

    fn acknowledge(
        &mut self,
        next: u32,
        numbers: &[u32],
        stamp: u32,
        now: Instant,
    ) -> Option<Duration> {
        if before(self.sent_limit, next) {
            return None;
        }
        // Control packets carry receiving-next without a window. Advance the
        // last advertised right edge by newly confirmed receive progress.
        if before(self.peer_next, next) {
            self.peer_limit = self
                .peer_limit
                .wrapping_add(next.wrapping_sub(self.peer_next));
            self.peer_next = next;
        }
        let mut sample = None;
        let start = self.start;
        self.outgoing.retain(|packet| {
            let Some(sent) = packet.sent_at else {
                return true;
            };
            if numbers.contains(&packet.number) {
                if !packet.retried && elapsed_ms(start, sent) == stamp {
                    sample = Some(now - sent);
                }
                return false;
            }
            !before(packet.number, next)
        });
        sample
    }

    fn update_rto(&mut self, sample: Duration) {
        let smoothed = if let Some(previous) = self.smoothed_rtt {
            self.rtt_deviation = (self.rtt_deviation * 3 + previous.abs_diff(sample)) / 4;
            (previous * 7 + sample) / 8
        } else {
            self.rtt_deviation = sample / 2;
            sample
        };
        self.smoothed_rtt = Some(smoothed);
        self.rto =
            (smoothed + self.rtt_deviation * 4).clamp(self.min_rto, Duration::from_millis(1500));
    }

    fn first_unacknowledged(&self) -> u32 {
        self.outgoing
            .front()
            .map_or(self.send_next, |packet| packet.number)
    }

    fn check_progress(&self, now: Instant) -> io::Result<()> {
        if now - self.last_rx >= IDLE && self.local_eof.is_none() && self.peer_close.is_none() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(eof) = self.local_eof
            && self.peer_close.is_none()
            && now - eof >= DRAIN
            && !self.outgoing.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mKCP send drain timed out",
            ));
        }
        if self.peer_close.is_none()
            && self
                .outgoing
                .front()
                .is_some_and(|packet| now - packet.queued_at >= IDLE)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mKCP send window stalled",
            ));
        }
        if self.peer_terminate.is_none()
            && let Some(peer) = self.peer_close
            && now - peer >= DRAIN
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mKCP peer close notice without Terminate",
            ));
        }
        Ok(())
    }

    async fn send_pending_ack(
        &mut self,
        udp: &PacketIo,
        options: &Options,
        announce: bool,
    ) -> io::Result<()> {
        if self.ack_dirty {
            let numbers = self.incoming.keys().copied().collect::<Vec<_>>();
            udp.send(
                options,
                codec::ack(
                    self.conv,
                    self.recv_next.wrapping_add(options.rx_window),
                    self.recv_next,
                    self.ack_stamp,
                    &numbers,
                    announce,
                ),
            )
            .await?;
            self.ack_dirty = false;
        }
        Ok(())
    }

    async fn tick(
        &mut self,
        udp: &PacketIo,
        options: &Options,
        now: Instant,
    ) -> io::Result<Option<DriverEnd>> {
        self.check_progress(now)?;
        let announce =
            self.local_eof.is_some() && self.peer_close.is_none() && self.termination.is_none();
        self.send_pending_ack(udp, options, announce).await?;
        if let Some(term) = self.peer_terminate {
            if !self.peer_delivery_complete() {
                if now - term.at >= TERMINATE_WAIT {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "mKCP peer terminated with undelivered DATA",
                    ));
                }
                return Ok(None);
            }
            let first = self.send_terminate(udp, options, now).await?;
            return Ok(
                (now - first.max(term.at) >= TERMINATE_LINGER).then_some(DriverEnd::PeerTerminated)
            );
        }
        let local_initiator =
            self.local_eof.is_some() && (self.peer_close.is_none() || self.announced_local_close);
        if self.termination.is_some() || (local_initiator && self.outgoing.is_empty()) {
            if let Some(start) = self.termination
                && self.peer_close.is_none()
                && now - start >= TERMINATE_WAIT
            {
                if !self.incoming.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "mKCP receive drain timed out",
                    ));
                }
                return Ok(Some(DriverEnd::LocalUnconfirmed));
            }
            if announce && !self.announced_local_close {
                self.send_control(udp, options, Control::Ping, true).await?;
                self.announced_local_close = true;
            }
            // Retain an independent local close in a simultaneous exchange.
            // For a peer-first close, stay in receive/ACK until its Terminate.
            if local_initiator {
                self.send_terminate(udp, options, now).await?;
            }
            return Ok(None);
        }
        self.send_data_window(udp, options, now, announce).await?;
        if now >= self.next_ping || (announce && !self.announced_local_close) {
            self.send_control(udp, options, Control::Ping, announce)
                .await?;
            self.announced_local_close |= announce;
            self.next_ping = now
                + if announce {
                    TERMINATE_PERIOD
                } else {
                    KEEPALIVE
                };
        }
        Ok(None)
    }

    async fn send_data_window(
        &mut self,
        udp: &PacketIo,
        options: &Options,
        now: Instant,
        announce: bool,
    ) -> io::Result<()> {
        let first = self.first_unacknowledged();
        let stamp = elapsed_ms(self.start, now);
        let max_in_flight = if options.congestion {
            self.control_window
        } else {
            options.tx_in_flight
        }
        .saturating_mul(options.cwnd_multiplier)
        .max(1);
        let mut total_in_flight = u32::try_from(
            self.outgoing
                .iter()
                .filter(|packet| packet.sent_at.is_some())
                .count(),
        )
        .unwrap_or(u32::MAX);
        let mut sent_this_tick = 0_u32;
        let mut lost_this_tick = 0_u32;
        for packet in &mut self.outgoing {
            if !before(packet.number, self.peer_limit) {
                break;
            }
            if now < packet.due {
                continue;
            }
            let segment = codec::data(
                self.conv,
                stamp,
                packet.number,
                first,
                &packet.bytes,
                announce,
            )?;
            udp.send(options, segment).await?;
            let is_retransmit = packet.sent_at.is_some();
            if is_retransmit {
                lost_this_tick = lost_this_tick.saturating_add(1);
            } else {
                total_in_flight = total_in_flight.saturating_add(1);
            }
            packet.retried |= is_retransmit;
            packet.sent_at = Some(now);
            packet.due = now
                + if packet.retried {
                    self.rto * 2
                } else {
                    self.rto
                };
            if packet.number == self.sent_limit {
                self.sent_limit = self.sent_limit.wrapping_add(1);
            }
            sent_this_tick = sent_this_tick.saturating_add(1);
            if sent_this_tick >= max_in_flight {
                break;
            }
        }
        if options.congestion && sent_this_tick > 0 && total_in_flight > 0 {
            let loss_rate = lost_this_tick.saturating_mul(100) / total_in_flight;
            if loss_rate >= 15 {
                self.control_window = (3 * self.control_window) / 4;
            }
            if loss_rate <= 5 {
                self.control_window = self.control_window.saturating_add(self.control_window / 4);
            }
            self.control_window = self
                .control_window
                .clamp(16.min(options.tx_in_flight), options.tx_in_flight);
        }
        Ok(())
    }

    async fn send_terminate(
        &mut self,
        udp: &PacketIo,
        options: &Options,
        now: Instant,
    ) -> io::Result<Instant> {
        if now >= self.next_term {
            self.send_control(udp, options, Control::Terminate, false)
                .await?;
            self.next_term = now + TERMINATE_PERIOD;
        }
        Ok(*self.termination.get_or_insert(now))
    }

    async fn send_control(
        &self,
        udp: &PacketIo,
        options: &Options,
        command: Control,
        close: bool,
    ) -> io::Result<()> {
        udp.send(
            options,
            codec::control(
                self.conv,
                command,
                self.first_unacknowledged(),
                self.recv_next,
                u32::try_from(self.rto.as_millis()).unwrap_or(u32::MAX),
                close,
            ),
        )
        .await
    }
}

fn elapsed_ms(start: Instant, now: Instant) -> u32 {
    let elapsed = now.saturating_duration_since(start).as_millis();
    // mKCP wire timestamps deliberately wrap modulo 2^32 milliseconds.
    u32::try_from(elapsed & u128::from(u32::MAX)).unwrap_or(u32::MAX)
}

fn before(left: u32, right: u32) -> bool {
    let distance = right.wrapping_sub(left);
    distance > 0 && distance < 0x8000_0000
}

enum Event {
    Packet(io::Result<Option<Packet>>),
    CopiedToApp(io::Result<usize>),
    ReadFromApp(io::Result<usize>),
    Tick,
}

async fn run(
    udp: &mut PacketIo,
    options: &Options,
    conv: u16,
    pipe: &mut DuplexStream,
    shared: &StreamSignals,
) -> io::Result<DriverEnd> {
    let mut state = Session::new(conv, options.tti, options.tx_in_flight);
    let (mut from_app, mut to_app) = tokio::io::split(pipe);
    let mut input = vec![0; options.mss];
    let mut wire = if matches!(udp, PacketIo::Dialed(_)) {
        vec![0; MAX_UDP_DATAGRAM]
    } else {
        Vec::new()
    };
    let mut clock = tokio::time::interval(options.tti);
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut app_receive_closed = false;
    loop {
        let receive = state.incoming.get(&state.recv_next);
        if !app_receive_closed && state.peer_delivery_complete() {
            to_app.shutdown().await?;
            app_receive_closed = true;
        }
        let event = tokio::select! {
            result = udp.recv(options, &mut wire) => Event::Packet(result),
            result = to_app.write(receive.map_or(&[], Bytes::as_ref)),
                if receive.is_some() && !app_receive_closed => Event::CopiedToApp(result),
            result = from_app.read(&mut input),
                if state.local_eof.is_none() && state.peer_close.is_none()
                    && state.outgoing.len() < options.tx_window_segments => Event::ReadFromApp(result),
            _ = clock.tick() => Event::Tick,
        };
        let now = Instant::now();
        match event {
            Event::Packet(result) => {
                if let Some(packet) = result?
                    && state.packet(packet, now, options.rx_window)
                {
                    shared.close_peer_write();
                }
            }
            Event::CopiedToApp(Ok(copied)) => {
                if let Some(chunk) = state.incoming.get_mut(&state.recv_next) {
                    chunk.advance(copied);
                    if chunk.is_empty() {
                        state.incoming.remove(&state.recv_next);
                        state.recv_next = state.recv_next.wrapping_add(1);
                        state.ack_dirty = true;
                    }
                }
            }
            Event::CopiedToApp(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
                // Both application halves are gone. Retire the wire after the
                // accepted uplink drains, while still acknowledging incoming data.
                app_receive_closed = true;
            }
            Event::CopiedToApp(Err(error)) => return Err(error),
            Event::ReadFromApp(result) => match result? {
                0 => {
                    state.local_eof.get_or_insert(now);
                }
                read => {
                    if let Some(bytes) = input.get(..read) {
                        state.push(bytes, now);
                    }
                }
            },
            Event::Tick => {
                if app_receive_closed {
                    while state.incoming.remove(&state.recv_next).is_some() {
                        state.recv_next = state.recv_next.wrapping_add(1);
                        state.ack_dirty = true;
                    }
                }
                if let Some(end) = state.tick(udp, options, now).await? {
                    return Ok(end);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use weneed_config_adapter::MkcpPlan;

    #[tokio::test]
    async fn idle_and_ack_stall_have_independent_deadlines() {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let (_sender, packets) = mpsc::channel(1);
        let peer = socket.local_addr().unwrap();
        let udp = PacketIo::Accepted {
            socket,
            peer,
            packets,
        };
        let options = Options::from_plan(&MkcpPlan::default());
        let mut state = Session::new(3, options.tti, options.tx_in_flight);
        let deadline = state.start + IDLE;
        let idle = state.tick(&udp, &options, deadline).await.unwrap_err();
        assert_eq!(idle.kind(), io::ErrorKind::TimedOut);
        state.push(b"never acknowledged", state.start);
        state.last_rx = deadline;
        let stall = state.tick(&udp, &options, deadline).await.unwrap_err();
        assert_eq!(stall.kind(), io::ErrorKind::TimedOut);
        assert_eq!(stall.to_string(), "mKCP send window stalled");
    }

    #[tokio::test]
    async fn a_close_notice_alone_never_supplies_eof() {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let peer = socket.local_addr().unwrap();
        let (_sender, packets) = mpsc::channel(1);
        let udp = PacketIo::Accepted {
            socket,
            peer,
            packets,
        };
        let options = Options::from_plan(&MkcpPlan::default());
        let mut state = Session::new(3, options.tti, options.tx_in_flight);
        state.peer_announced(state.start);
        assert!(!state.peer_delivery_complete());
        let error = state
            .tick(&udp, &options, state.start + DRAIN)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn peer_notice_wakes_blocked_writer_without_closing_read_side() {
        let (pipe, mut transport) = tokio::io::duplex(1);
        let shared = Arc::new(StreamSignals::default());
        let mut stream = Stream {
            pipe,
            shared: Arc::clone(&shared),
        };
        stream.write_all(b"1").await.unwrap();
        let reject = async {
            let error = stream.write(b"2").await.unwrap_err();
            assert!(is_peer_write_closed(&error));
        };
        let announce = async {
            tokio::task::yield_now().await;
            shared.close_peer_write();
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(reject, announce);
        })
        .await
        .unwrap();
        transport.write_all(b"r").await.unwrap();
        let mut output = [0; 1];
        stream.read_exact(&mut output).await.unwrap();
        assert_eq!(output, *b"r");
    }

    #[tokio::test]
    async fn simultaneous_notices_can_finish_an_independent_local_close() {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let (_sender, packets) = mpsc::channel(1);
        let udp = PacketIo::Accepted {
            socket,
            peer,
            packets,
        };
        let options = Options::from_plan(&MkcpPlan::default());
        let mut state = Session::new(3, options.tti, options.tx_in_flight);
        state.push(b"final DATA", state.start);
        state.local_eof = Some(state.start);
        assert_eq!(state.tick(&udp, &options, state.start).await.unwrap(), None);
        let mut bytes = [0; 1500];
        for _ in 0..2 {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(
                options
                    .codec
                    .decode(&mut bytes[..len])
                    .unwrap()
                    .into_segments()
                    .next()
                    .unwrap()
                    .close
            );
        }

        let now = state.start + options.tti;
        let mut peer_ack = options
            .codec
            .seal(codec::ack(3, 129, 1, 0, &[], true))
            .unwrap();
        assert!(state.packet(
            options.codec.decode(&mut peer_ack).unwrap(),
            now,
            options.rx_window,
        ));
        assert!(state.outgoing.is_empty());
        assert_eq!(state.tick(&udp, &options, now).await.unwrap(), None);
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let reply = options
            .codec
            .decode(&mut bytes[..len])
            .unwrap()
            .into_segments()
            .next()
            .unwrap();
        assert!(!reply.close);
        assert!(matches!(
            reply.body,
            SegmentBody::Control {
                command: Control::Terminate,
                ..
            }
        ));
    }

    #[test]
    fn a_stopped_driver_cannot_signal_retryable_interruption() {
        let failure = super::MkcpDriverFailure {
            kind: io::ErrorKind::Interrupted,
            raw_os_error: None,
        };
        assert_eq!(failure.io_error().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn classify_run_error_distinguishes_shutdown_revocation_and_real_io_errors() {
        let live_cancel = CancellationToken::new();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let revoked = CancellationToken::new();
        revoked.cancel();

        let stopped_err = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::NetworkAdmissionError::Stopped,
        );
        assert_eq!(
            classify_run_error(&stopped_err, &live_cancel, Some(&live_cancel)),
            DriverEnd::Cancelled
        );

        let stale_err = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::NetworkAdmissionError::StaleCandidate,
        );
        assert_eq!(
            classify_run_error(&stale_err, &live_cancel, Some(&live_cancel)),
            DriverEnd::PathRevoked
        );

        let generic_abort = io::Error::new(io::ErrorKind::ConnectionAborted, "socket closed");
        assert_eq!(
            classify_run_error(&generic_abort, &cancelled, Some(&live_cancel)),
            DriverEnd::Cancelled
        );
        assert_eq!(
            classify_run_error(&generic_abort, &live_cancel, Some(&revoked)),
            DriverEnd::PathRevoked
        );
        assert_eq!(
            classify_run_error(&generic_abort, &live_cancel, Some(&live_cancel)),
            DriverEnd::Failed(MkcpDriverFailure {
                kind: io::ErrorKind::ConnectionAborted,
                raw_os_error: None,
            })
        );
    }
}
