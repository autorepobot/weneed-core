// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Config-driven plaintext VLESS raw TCP server inbound.
//!
//! The plaintext listener is the non-Reality half of the raw server-inbound
//! goal. It binds one validated VLESS inbound from official configuration,
//! accepts connections under explicit local budgets, and hands each
//! authenticated session to the shared [`VlessTcpService`] application core
//! (routing, dispatch, body relay). The default `Sync` execution path is
//! untouched: this module exists only under the explicit
//! `experimental-vless-raw-async` feature.
//!
//! Server half-close contract (registered 2026-09-25, C1-C6):
//! - local application EOF immediately becomes `shutdown(Write)` toward the
//!   target (plaintext TCP FIN; no `close_notify` exists on this transport);
//! - target EOF is delivered to the local application at once while the
//!   reverse direction stays open;
//! - cancellation, drops, and hard errors end the whole session and are never
//!   re-labelled as a clean half-close;
//! - no hidden one-direction teardown timers exist anywhere in this module.

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan, RoutingPlan, StreamNetwork,
    StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_tcp::{
    RelayDuplexClient, VlessTcpDispatch, VlessTcpService, relay_encrypted_tcp, retryable_relay_io,
};
use crate::tcp_inbound::TcpInboundListener;
use crate::{VisionStream, VlessBodyMode, VlessTransport};

const MAX_RECORDED_FAILURE_BYTES: usize = 4_096;
const RELAY_BUFFER_BYTES: usize = 16 * 1024;

/// Programmatic resource limits for the plaintext VLESS server listener.
///
/// These limits are deliberately not public JSON fields. The executable owner
/// must choose them from its local resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlainVlessServerPolicy {
    max_active_connections: usize,
    max_pending_handshakes: usize,
    cancellation_poll: Duration,
    handshake_timeout: Option<Duration>,
}

impl PlainVlessServerPolicy {
    /// Validates the listener's bounded connection and handshake budgets.
    ///
    /// # Errors
    /// Returns a typed policy error for zero limits, a handshake budget larger
    /// than the total connection budget, or a zero cancellation poll interval.
    pub fn new(
        max_active_connections: usize,
        max_pending_handshakes: usize,
        cancellation_poll: Duration,
    ) -> Result<Self, PlainVlessServerPolicyError> {
        if max_active_connections == 0 {
            return Err(PlainVlessServerPolicyError::ZeroActiveConnections);
        }
        if max_pending_handshakes == 0 {
            return Err(PlainVlessServerPolicyError::ZeroPendingHandshakes);
        }
        if max_pending_handshakes > max_active_connections {
            return Err(
                PlainVlessServerPolicyError::HandshakeLimitExceedsConnectionLimit {
                    handshakes: max_pending_handshakes,
                    connections: max_active_connections,
                },
            );
        }
        if cancellation_poll.is_zero() {
            return Err(PlainVlessServerPolicyError::ZeroCancellationPoll);
        }
        Ok(Self {
            max_active_connections,
            max_pending_handshakes,
            cancellation_poll,
            handshake_timeout: None,
        })
    }

    #[must_use]
    pub const fn max_active_connections(self) -> usize {
        self.max_active_connections
    }

    #[must_use]
    pub const fn max_pending_handshakes(self) -> usize {
        self.max_pending_handshakes
    }

    #[must_use]
    pub const fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }

    /// Applies an explicit owner-supplied limit to handshake protocol I/O,
    /// measured from accept rather than reset by each byte. The standalone
    /// constructor has no implicit budget. Resolver/dialer calls remain
    /// governed by their own contracts.
    ///
    /// # Errors
    /// Rejects a zero timeout.
    pub fn with_handshake_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, PlainVlessServerPolicyError> {
        if timeout.is_zero() {
            return Err(PlainVlessServerPolicyError::ZeroHandshakeTimeout);
        }
        self.handshake_timeout = Some(timeout);
        Ok(self)
    }

    #[must_use]
    pub const fn handshake_timeout(self) -> Option<Duration> {
        self.handshake_timeout
    }
}

/// Invalid programmatic plaintext VLESS server limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlainVlessServerPolicyError {
    ZeroActiveConnections,
    ZeroPendingHandshakes,
    HandshakeLimitExceedsConnectionLimit {
        handshakes: usize,
        connections: usize,
    },
    ZeroCancellationPoll,
    ZeroHandshakeTimeout,
}

impl fmt::Display for PlainVlessServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroActiveConnections => formatter
                .write_str("plaintext VLESS server active-connection limit must be non-zero"),
            Self::ZeroPendingHandshakes => formatter
                .write_str("plaintext VLESS server pending-handshake limit must be non-zero"),
            Self::HandshakeLimitExceedsConnectionLimit {
                handshakes,
                connections,
            } => write!(
                formatter,
                "plaintext VLESS server handshake limit {handshakes} exceeds connection limit {connections}"
            ),
            Self::ZeroCancellationPoll => {
                formatter.write_str("plaintext VLESS server cancellation poll must be non-zero")
            }
            Self::ZeroHandshakeTimeout => {
                formatter.write_str("plaintext VLESS server handshake timeout must be non-zero")
            }
        }
    }
}

impl Error for PlainVlessServerPolicyError {}

/// Plaintext VLESS application I/O with bounded cancellation polling.
///
/// This is the plaintext transport's counterpart of
/// `CancellationAwareAuthenticatedSession`: transient socket timeouts remain
/// internal to the adapter, application callers see ordinary blocking `Read`
/// and `Write` behavior, and the shared cancellation token surfaces
/// `Interrupted` once set.
pub struct CancellationAwarePlainSession {
    stream: TcpStream,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
    surface_retryable_reads: bool,
    handshake_started_at: Instant,
    handshake_timeout: Option<Duration>,
    handshaking: bool,
}

// std Read::read_exact/Write::write_all retry Interrupted. During handshake
// cancellation must pass through those helpers once, without becoming a busy
// loop. The private marker distinguishes it from genuine ConnectionAborted.
#[derive(Debug)]
struct PlainHandshakeCancelled;

impl fmt::Display for PlainHandshakeCancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("plaintext VLESS handshake was cancelled")
    }
}

impl Error for PlainHandshakeCancelled {}

impl CancellationAwarePlainSession {
    fn new(
        stream: TcpStream,
        cancellation: CancellationToken,
        poll: Duration,
        handshake_started_at: Instant,
        handshake_timeout: Option<Duration>,
    ) -> io::Result<Self> {
        if poll.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "plaintext VLESS I/O cancellation poll must be non-zero",
            ));
        }
        stream.set_read_timeout(Some(poll))?;
        if let Err(error) = stream.set_write_timeout(Some(poll)) {
            let _ignored = stream.set_read_timeout(None);
            return Err(error);
        }
        Ok(Self {
            stream,
            cancellation,
            cancellation_poll: poll,
            surface_retryable_reads: false,
            handshake_started_at,
            handshake_timeout,
            handshaking: true,
        })
    }

    /// Makes socket polling timeouts visible to a synchronization adapter.
    ///
    /// The default remains ordinary blocking application I/O. This switch is
    /// used by the mutex-held duplex relays so a polling direction yields
    /// between turns, and by the split plaintext relay so a stopped direction
    /// notices the stop flag within one poll cycle.
    fn surface_retryable_reads(&mut self) {
        self.surface_retryable_reads = true;
    }

    /// Returns the configured cancellation polling interval.
    #[must_use]
    pub const fn cancellation_poll(&self) -> Duration {
        self.cancellation_poll
    }

    /// Returns whether the owning server requested cancellation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Flushes and half-closes the plaintext write direction.
    ///
    /// Plaintext has no `close_notify`; the application EOF is the ordered TCP
    /// FIN produced by `shutdown(Write)` after every queued byte flushed.
    ///
    /// # Errors
    /// Returns the first flush or socket shutdown error.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.stream.shutdown(Shutdown::Write)
    }

    /// Clones the socket for the independent plaintext write half.
    ///
    /// Plain VLESS bodies keep no cross-direction stream state, so the relay
    /// splits the socket instead of sharing one mutex-held duplex object.
    fn try_clone_write_half(&self) -> io::Result<PlainSessionWriteHalf> {
        Ok(PlainSessionWriteHalf {
            stream: self.stream.try_clone()?,
            cancellation: self.cancellation.clone(),
        })
    }

    fn check_cancellation(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            if self.handshaking {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    PlainHandshakeCancelled,
                ))
            } else {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "plaintext VLESS session was cancelled",
                ))
            }
        } else if self
            .handshake_timeout
            .is_some_and(|timeout| self.handshake_started_at.elapsed() >= timeout)
        {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "plaintext VLESS handshake deadline expired",
            ))
        } else {
            Ok(())
        }
    }

    fn apply_handshake_poll(&self, write: bool) -> io::Result<()> {
        let Some(timeout) = self.handshake_timeout else {
            return Ok(());
        };
        let remaining = timeout.saturating_sub(self.handshake_started_at.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "plaintext VLESS handshake deadline expired",
            ));
        }
        let timeout = Some(self.cancellation_poll.min(remaining));
        if write {
            self.stream.set_write_timeout(timeout)
        } else {
            self.stream.set_read_timeout(timeout)
        }
    }

    fn finish_handshake(&mut self) -> io::Result<()> {
        self.check_cancellation()?;
        self.handshake_timeout = None;
        self.handshaking = false;
        self.stream.set_read_timeout(Some(self.cancellation_poll))?;
        self.stream.set_write_timeout(Some(self.cancellation_poll))
    }
}

impl Read for CancellationAwarePlainSession {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            self.check_cancellation()?;
            self.apply_handshake_poll(false)?;
            match self.stream.read(output) {
                Err(error) if retryable_relay_io(&error) && !self.surface_retryable_reads => {}
                result => return result,
            }
        }
    }
}

impl crate::VisionDirectIo for CancellationAwarePlainSession {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        weneed_vision_core::RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.check_cancellation()
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        self.check_cancellation()
    }
}

impl Write for CancellationAwarePlainSession {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        loop {
            self.check_cancellation()?;
            self.apply_handshake_poll(true)?;
            match self.stream.write(input) {
                Err(error) if retryable_relay_io(&error) => {}
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.check_cancellation()?;
            match self.stream.flush() {
                Err(error) if retryable_relay_io(&error) => {}
                result => return result,
            }
        }
    }
}

impl RelayDuplexClient for CancellationAwarePlainSession {
    fn relay_cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    fn relay_cancelled(&mut self) -> bool {
        self.is_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.close_write()
    }

    fn relay_poll(&self) -> Duration {
        self.cancellation_poll()
    }
}

/// Independent write direction of one split plaintext session.
struct PlainSessionWriteHalf {
    stream: TcpStream,
    cancellation: CancellationToken,
}

impl PlainSessionWriteHalf {
    fn close_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.stream.shutdown(Shutdown::Write)
    }

    fn check_cancellation(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "plaintext VLESS session was cancelled",
            ))
        } else {
            Ok(())
        }
    }
}

impl Write for PlainSessionWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        // The split relay owns retries so it can also observe its peer's stop
        // flag; unlike framed codecs, a raw TCP short write is resumable.
        self.check_cancellation()?;
        self.stream.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.check_cancellation()?;
            match self.stream.flush() {
                Err(error) if retryable_relay_io(&error) => {}
                result => return result,
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PlainDirectionEnd {
    EndOfStream,
    Cancelled,
}

/// Relays one established plaintext VLESS body stream to its target.
///
/// The socket splits into independent directions (plain bodies share no
/// stream state). Each direction propagates its own EOF immediately: upload
/// EOF becomes `shutdown(Write)` toward the target, and target EOF becomes a
/// flushed `shutdown(Write)` toward the client while the reverse direction
/// stays open (C1/C2). Cancellation is the whole-session outcome (C4).
///
/// # Errors
/// Returns the first socket error that is neither a polling timeout nor a
/// cancellation.
pub fn relay_plain_tcp(
    mut client: CancellationAwarePlainSession,
    target: TcpStream,
) -> io::Result<AuthenticatedRelayTermination> {
    let poll = client.cancellation_poll();
    let cancellation = client.cancellation.clone();
    target.set_read_timeout(Some(poll))?;
    target.set_write_timeout(Some(poll))?;
    client.surface_retryable_reads();
    let mut client_writer = client.try_clone_write_half()?;
    let target_reader = target.try_clone()?;
    let target_writer = target;
    let uplink_shutdown = target_writer.try_clone()?;
    let downlink_shutdown = target_reader.try_clone()?;
    let stop = Arc::new(AtomicBool::new(false));

    let (uplink, downlink) = thread::scope(|scope| {
        let uplink_stop = Arc::clone(&stop);
        let uplink = scope.spawn(move || {
            let result = relay_plain_uplink(&mut client, target_writer, &uplink_stop);
            if !matches!(result, Ok(PlainDirectionEnd::EndOfStream)) {
                uplink_stop.store(true, Ordering::SeqCst);
                let _ignored = uplink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        let downlink_stop = Arc::clone(&stop);
        let downlink = scope.spawn(move || {
            let result = relay_plain_downlink(&mut client_writer, target_reader, &downlink_stop);
            if !matches!(result, Ok(PlainDirectionEnd::EndOfStream)) {
                downlink_stop.store(true, Ordering::SeqCst);
                let _ignored = downlink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        (uplink.join(), downlink.join())
    });

    let uplink = uplink.map_err(|_| io::Error::other("plaintext VLESS relay worker panicked"))?;
    let downlink =
        downlink.map_err(|_| io::Error::other("plaintext VLESS relay worker panicked"))?;
    let classify = |result: io::Result<PlainDirectionEnd>| match result {
        Err(error) if error.kind() == io::ErrorKind::Interrupted && cancellation.is_cancelled() => {
            Ok(PlainDirectionEnd::Cancelled)
        }
        result => result,
    };
    match (classify(uplink)?, classify(downlink)?) {
        (PlainDirectionEnd::Cancelled, _) | (_, PlainDirectionEnd::Cancelled) => {
            Ok(AuthenticatedRelayTermination::Cancelled)
        }
        (PlainDirectionEnd::EndOfStream, PlainDirectionEnd::EndOfStream) => {
            Ok(AuthenticatedRelayTermination::EndOfStream)
        }
    }
}

fn relay_plain_uplink(
    client: &mut CancellationAwarePlainSession,
    mut target: TcpStream,
    stop: &AtomicBool,
) -> io::Result<PlainDirectionEnd> {
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        if stop.load(Ordering::SeqCst) || client.is_cancelled() {
            return Ok(PlainDirectionEnd::Cancelled);
        }
        match client.read(&mut buffer) {
            Ok(0) => {
                target.shutdown(Shutdown::Write)?;
                return Ok(PlainDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
                })?;
                write_plain_target_retry(&mut target, chunk, stop, &client.cancellation)?;
            }
            Err(_) if client.is_cancelled() => return Ok(PlainDirectionEnd::Cancelled),
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(PlainDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn relay_plain_downlink(
    client: &mut PlainSessionWriteHalf,
    mut target: TcpStream,
    stop: &AtomicBool,
) -> io::Result<PlainDirectionEnd> {
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        if stop.load(Ordering::SeqCst) || client.cancellation.is_cancelled() {
            return Ok(PlainDirectionEnd::Cancelled);
        }
        match target.read(&mut buffer) {
            Ok(0) => {
                client.close_write()?;
                return Ok(PlainDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
                })?;
                write_plain_client_retry(client, chunk, stop)?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(PlainDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn write_plain_target_retry(
    target: &mut TcpStream,
    bytes: &[u8],
    stop: &AtomicBool,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if stop.load(Ordering::SeqCst) || cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "plaintext VLESS relay stopped",
            ));
        }
        match target.write(remaining) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                remaining = remaining.get(written..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
                })?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_plain_client_retry(
    client: &mut PlainSessionWriteHalf,
    bytes: &[u8],
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        // An Interrupted error from the adapter is terminal when its owner
        // cancelled; retrying it would spin after the uplink already saw EOF.
        client.check_cancellation()?;
        if stop.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "plaintext VLESS relay stopped",
            ));
        }
        match client.write(remaining) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                remaining = remaining.get(written..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
                })?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Execution engine that produced a server run report.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RawServerExecution {
    /// The original bounded worker plus scoped relay threads executor.
    #[default]
    SyncBounded,
    /// The shared async executor: one runtime, every connection one task.
    AsyncShared,
}

/// Failure while composing the config-driven plaintext VLESS server listener.
#[derive(Debug)]
pub enum PlainVlessServerBuildError {
    /// The selected inbound is not a VLESS inbound.
    UnsupportedInboundProtocol,
    /// The inbound listener address or port shape is unsupported.
    UnsupportedListenShape,
    /// The inbound stream transport is not raw TCP.
    UnsupportedStreamNetwork,
    /// The inbound stream security is Reality; that form uses the
    /// config-driven Reality server path instead of the plaintext listener.
    RealitySecurityUsesRealityServerForm,
    /// The inbound stream security is not implemented by this server form.
    UnsupportedStreamSecurity(&'static str),
    /// The inbound stream carries a field this server form cannot honor.
    UnsupportedStreamField(&'static str),
    /// The application service rejected the validated plans.
    Service(crate::PlainVlessTcpServiceBuildError),
    /// Binding the configured listener address failed.
    Bind(io::Error),
}

impl fmt::Display for PlainVlessServerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedInboundProtocol => {
                formatter.write_str("plaintext VLESS server requires a VLESS inbound")
            }
            Self::UnsupportedListenShape => formatter.write_str(
                "plaintext VLESS server requires exactly one explicit non-zero port",
            ),
            Self::UnsupportedStreamNetwork => {
                formatter.write_str("plaintext VLESS server requires the raw TCP transport")
            }
            Self::RealitySecurityUsesRealityServerForm => formatter.write_str(
                "Reality security uses the config-driven Reality server form, not the plaintext listener",
            ),
            Self::UnsupportedStreamSecurity(security) => write!(
                formatter,
                "plaintext VLESS server does not implement stream security {security}"
            ),
            Self::UnsupportedStreamField(field) => write!(
                formatter,
                "plaintext VLESS server cannot honor streamSettings field {field}"
            ),
            Self::Service(error) => error.fmt(formatter),
            Self::Bind(error) => write!(formatter, "binding plaintext VLESS listener: {error}"),
        }
    }
}

impl PlainVlessServerBuildError {
    /// Static description of this failure for `Copy` error surfaces.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self {
            Self::UnsupportedInboundProtocol => "plaintext VLESS server requires a VLESS inbound",
            Self::UnsupportedListenShape => {
                "plaintext VLESS server requires exactly one explicit non-zero port"
            }
            Self::UnsupportedStreamNetwork => {
                "plaintext VLESS server requires the raw TCP transport"
            }
            Self::RealitySecurityUsesRealityServerForm => {
                "Reality security uses the config-driven Reality server form, not the plaintext listener"
            }
            Self::UnsupportedStreamSecurity(_) => {
                "plaintext VLESS server does not implement this stream security"
            }
            Self::UnsupportedStreamField(_) => {
                "plaintext VLESS server cannot honor this streamSettings field"
            }
            Self::Service(_) => "the application service rejected the validated plans",
            Self::Bind(_) => "binding plaintext VLESS listener failed",
        }
    }
}

impl Error for PlainVlessServerBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::Bind(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::PlainVlessTcpServiceBuildError> for PlainVlessServerBuildError {
    fn from(error: crate::PlainVlessTcpServiceBuildError) -> Self {
        Self::Service(error)
    }
}

/// Bounded summary produced after the server has stopped and joined workers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PlainVlessServerRunReport {
    accepted_connections: usize,
    handshake_failures: usize,
    handshakes_cancelled: usize,
    dispatch_failures: usize,
    sessions_started: usize,
    sessions_completed: usize,
    sessions_blocked: usize,
    sessions_cancelled: usize,
    relay_failures: usize,
    worker_panics: usize,
    peak_active_connections: usize,
    peak_pending_handshakes: usize,
    first_handshake_failure: Option<Box<str>>,
    first_dispatch_failure: Option<Box<str>>,
    first_relay_failure: Option<Box<str>>,
    execution: RawServerExecution,
}

macro_rules! plain_report_getter {
    ($name:ident, $field:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$field
        }
    };
}

impl PlainVlessServerRunReport {
    plain_report_getter!(accepted_connections, accepted_connections);
    plain_report_getter!(handshake_failures, handshake_failures);
    plain_report_getter!(handshakes_cancelled, handshakes_cancelled);
    plain_report_getter!(dispatch_failures, dispatch_failures);
    plain_report_getter!(sessions_started, sessions_started);
    plain_report_getter!(sessions_completed, sessions_completed);
    plain_report_getter!(sessions_blocked, sessions_blocked);
    plain_report_getter!(sessions_cancelled, sessions_cancelled);
    plain_report_getter!(relay_failures, relay_failures);
    plain_report_getter!(worker_panics, worker_panics);
    plain_report_getter!(peak_active_connections, peak_active_connections);
    plain_report_getter!(peak_pending_handshakes, peak_pending_handshakes);

    #[must_use]
    pub fn first_handshake_failure(&self) -> Option<&str> {
        self.first_handshake_failure.as_deref()
    }

    #[must_use]
    pub fn first_dispatch_failure(&self) -> Option<&str> {
        self.first_dispatch_failure.as_deref()
    }

    #[must_use]
    pub fn first_relay_failure(&self) -> Option<&str> {
        self.first_relay_failure.as_deref()
    }

    /// The execution engine that produced this report.
    #[must_use]
    pub const fn execution(&self) -> RawServerExecution {
        self.execution
    }

    /// Assembles the terminal report from the async engine's bounded
    /// observer; every field keeps the sync report's name and semantics.
    #[must_use]
    pub fn from_async_observer(
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Self {
        let snapshot = observer.snapshot();
        Self {
            accepted_connections: snapshot.accepted,
            handshake_failures: snapshot.handshake_failures,
            handshakes_cancelled: snapshot.handshakes_cancelled,
            dispatch_failures: snapshot.dispatch_failures,
            sessions_started: snapshot.sessions_started,
            sessions_completed: snapshot.sessions_completed,
            sessions_blocked: snapshot.sessions_blocked,
            sessions_cancelled: snapshot.sessions_cancelled,
            relay_failures: snapshot.relay_failures,
            worker_panics: snapshot.worker_panics,
            peak_active_connections: snapshot.active_peak,
            peak_pending_handshakes: snapshot.handshake_peak,
            first_handshake_failure: snapshot.first_handshake_failure,
            first_dispatch_failure: snapshot.first_dispatch_failure,
            first_relay_failure: snapshot.first_relay_failure,
            execution: RawServerExecution::AsyncShared,
        }
    }
}

/// Fatal listener or worker-creation failure after all existing workers joined.
#[derive(Debug)]
pub enum PlainVlessServerServeError {
    Listener {
        source: io::Error,
        report: Box<PlainVlessServerRunReport>,
    },
    WorkerSpawn {
        source: io::Error,
        report: Box<PlainVlessServerRunReport>,
    },
}

impl PlainVlessServerServeError {
    #[must_use]
    pub fn report(&self) -> &PlainVlessServerRunReport {
        match self {
            Self::Listener { report, .. } | Self::WorkerSpawn { report, .. } => report.as_ref(),
        }
    }
}

impl fmt::Display for PlainVlessServerServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listener { source, .. } => {
                write!(formatter, "plaintext VLESS listener failed: {source}")
            }
            Self::WorkerSpawn { source, .. } => {
                write!(
                    formatter,
                    "spawning plaintext VLESS connection worker: {source}"
                )
            }
        }
    }
}

impl Error for PlainVlessServerServeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Listener { source, .. } | Self::WorkerSpawn { source, .. } => Some(source),
        }
    }
}

/// One bound config-driven plaintext VLESS raw TCP server.
pub struct PlainVlessServer<R, D, S> {
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
}

impl<R, D, S> PlainVlessServer<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Builds and binds the plaintext VLESS server from validated plans.
    ///
    /// The inbound must be a VLESS inbound with one explicit non-zero port and
    /// either no `streamSettings` or a raw-TCP one with `security: "none"`.
    /// Reality security is rejected with a typed pointer to the Reality server
    /// form; every other non-plaintext transport shape is rejected as well.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, service-composition, or
    /// bind failure.
    pub fn from_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        policy: PlainVlessServerPolicy,
    ) -> Result<Self, PlainVlessServerBuildError> {
        Self::prepare_plan(
            inbound, outbounds, routing, resolver, dialer, selector, policy,
        )?
        .bind()
    }

    /// Validates the same plans without creating any socket. The returned
    /// value binds the listener exactly once when the owning lifecycle starts.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, or service-composition
    /// failure; no bind is attempted here.
    pub fn prepare_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        policy: PlainVlessServerPolicy,
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        Self::prepare_plan_options(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (policy, None),
        )
    }

    /// Validates plans using a shared [`crate::server_network::ServerNetwork`] without binding.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, or service-composition failure.
    pub fn prepare_plan_with_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        setup: (
            PlainVlessServerPolicy,
            Arc<crate::server_network::ServerNetwork>,
        ),
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        Self::prepare_plan_options(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (setup.0, Some(setup.1)),
        )
    }

    fn prepare_plan_options(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        setup: (
            PlainVlessServerPolicy,
            Option<Arc<crate::server_network::ServerNetwork>>,
        ),
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        let (policy, network) = setup;
        if inbound.vless().is_none() {
            return Err(PlainVlessServerBuildError::UnsupportedInboundProtocol);
        }
        let ip = match inbound.listen() {
            InboundListenPlan::Ip(ip) => *ip,
            InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
            InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let [port] = inbound.ports() else {
            return Err(PlainVlessServerBuildError::UnsupportedListenShape);
        };
        if port.from() == 0 || port.from() != port.to() {
            return Err(PlainVlessServerBuildError::UnsupportedListenShape);
        }
        if let Some(stream) = inbound.stream() {
            if stream.address().is_some() {
                return Err(PlainVlessServerBuildError::UnsupportedStreamField(
                    "address",
                ));
            }
            if stream.port().is_some() {
                return Err(PlainVlessServerBuildError::UnsupportedStreamField("port"));
            }
            if stream.network() != StreamNetwork::Tcp {
                return Err(PlainVlessServerBuildError::UnsupportedStreamNetwork);
            }
            match stream.security() {
                StreamSecurityPlan::None => {}
                StreamSecurityPlan::Reality(_) => {
                    return Err(PlainVlessServerBuildError::RealitySecurityUsesRealityServerForm);
                }
                StreamSecurityPlan::Tls(_) => {
                    return Err(PlainVlessServerBuildError::UnsupportedStreamSecurity("tls"));
                }
            }
        }
        let resource_budgets = network
            .as_ref()
            .and_then(|net| net.resource_budgets().cloned())
            .or_else(crate::connection_budget::current_resource_budgets);
        let inbound_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        let service = Arc::new(VlessTcpService::from_plans_with_network(
            inbound, outbounds, routing, resolver, dialer, selector, network,
        )?);
        Ok(PreparedPlainVlessServer {
            bind_addr: SocketAddr::new(ip, port.from()),
            access_control: inbound.access_control().cloned(),
            resource_budgets,
            inbound_budget,
            service,
            policy,
        })
    }

    /// Returns the actual local listener address.
    ///
    /// # Errors
    /// Returns the platform socket error when the address cannot be queried.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.socket.local_addr()
    }

    /// Runs the bounded blocking listener until `cancellation` is set.
    ///
    /// The kernel listen backlog is the only queue: when either local budget
    /// is full, this method stops accepting new sockets. Every accepted
    /// connection authenticates, routes, dials, and relays through the shared
    /// application service on its own worker; cancellation ends every live
    /// session as a whole (never as a half-close).
    ///
    /// # Errors
    /// Returns only listener or OS worker-creation failures. Per-connection
    /// handshake, dispatch, relay, and panic outcomes are bounded in the
    /// report.
    pub fn serve(
        self,
        cancellation: &CancellationToken,
    ) -> Result<PlainVlessServerRunReport, PlainVlessServerServeError>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        let service = self.service;
        let policy = self.policy;
        serve_raw_connections(
            self.listener,
            policy,
            cancellation,
            "plain-vless-connection",
            move |socket, reservation, cancellation, accepted_at, counters| {
                run_plain_connection(
                    socket,
                    reservation,
                    &service,
                    &cancellation,
                    policy,
                    accepted_at,
                    &counters,
                );
            },
        )
    }

    /// Runs this listener on the shared async executor (design §3). The sync
    /// `serve` executor is untouched and remains the engine for plaintext
    /// inbounds carrying Vision-flow or VLESS-encryption users.
    ///
    /// `drain_budget` bounds the task drain on shutdown (the Core passes its
    /// listener shutdown timeout); after it expires, remaining tasks are
    /// aborted and joined before the runtime shuts down.
    ///
    /// # Errors
    /// Only listener or executor/bridge creation failures are fatal; every
    /// completed count is retained in the assembled report.
    pub fn serve_async(
        self,
        cancellation: &CancellationToken,
        drain_budget: Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Result<PlainVlessServerRunReport, PlainVlessServerServeError>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        match crate::raw_server_async::serve_plain_async(
            self.listener,
            self.service,
            self.policy,
            drain_budget,
            cancellation,
            observer,
        ) {
            Ok(()) => Ok(PlainVlessServerRunReport::from_async_observer(observer)),
            Err(crate::raw_server_async::RawAsyncServeFatal::Listener(source)) => {
                Err(PlainVlessServerServeError::Listener {
                    source,
                    report: Box::new(PlainVlessServerRunReport::from_async_observer(observer)),
                })
            }
            Err(crate::raw_server_async::RawAsyncServeFatal::WorkerSpawn(source)) => {
                Err(PlainVlessServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(PlainVlessServerRunReport::from_async_observer(observer)),
                })
            }
        }
    }

    /// Test-only variant with a session-panic injection point.
    ///
    /// # Errors
    /// Returns listener or async executor/bridge startup failures.
    #[cfg(test)]
    pub fn serve_async_for_test(
        self,
        cancellation: &CancellationToken,
        drain_budget: Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
        panic_on_session: Option<usize>,
    ) -> Result<(), crate::raw_server_async::RawAsyncServeFatal>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        crate::raw_server_async::serve_plain_async_for_test(
            self.listener,
            self.service,
            self.policy,
            drain_budget,
            cancellation,
            observer,
            panic_on_session,
        )
    }
}

/// The existing raw listener's bounded worker owner, shared with ordinary TLS.
/// The handler occupies the same single connection worker as the plain path.
///
/// # Errors
/// Returns listener accept/configuration failures or worker-thread spawn failures.
pub fn serve_raw_connections<F>(
    listener: TcpInboundListener,
    policy: PlainVlessServerPolicy,
    cancellation: &CancellationToken,
    worker_prefix: &'static str,
    run_connection: F,
) -> Result<PlainVlessServerRunReport, PlainVlessServerServeError>
where
    F: Fn(TcpStream, PlainConnectionReservation, CancellationToken, Instant, Arc<PlainRunCounters>)
        + Send
        + Sync
        + 'static,
{
    if let Err(source) = listener.socket.set_nonblocking(true) {
        return Err(PlainVlessServerServeError::Listener {
            source,
            report: Box::new(PlainVlessServerRunReport::default()),
        });
    }
    let gate = Arc::new(PlainConnectionGate::new(policy));
    let counters = Arc::new(PlainRunCounters::default());
    let mut workers = PlainWorkerSet::new(cancellation.clone(), Arc::clone(&counters));
    let mut fatal = None;
    let poll = policy.cancellation_poll();
    let run_connection = Arc::new(run_connection);

    while gate.wait_for_capacity(cancellation) {
        workers.reap_finished();
        match listener.socket.accept() {
            Ok((socket, peer)) => {
                let Ok(outer_permit) = listener.admit_peer(peer.ip()) else {
                    continue;
                };
                let accepted_at = Instant::now();
                let reservation = gate.admit().with_outer_permit(outer_permit);
                let worker_number =
                    counters.accepted_connections.fetch_add(1, Ordering::AcqRel) + 1;
                let worker_run = Arc::clone(&run_connection);
                let worker_cancellation = cancellation.clone();
                let worker_counters = Arc::clone(&counters);
                let spawn = thread::Builder::new()
                    .name(format!("{worker_prefix}-{worker_number}"))
                    .spawn(move || {
                        let result = catch_unwind(AssertUnwindSafe(|| {
                            worker_run(
                                socket,
                                reservation,
                                worker_cancellation,
                                accepted_at,
                                Arc::clone(&worker_counters),
                            );
                        }));
                        if result.is_err() {
                            worker_counters.worker_panics.fetch_add(1, Ordering::AcqRel);
                        }
                    });
                match spawn {
                    Ok(worker) => workers.push(worker),
                    Err(source) => {
                        fatal = Some(PlainFatalServeError::WorkerSpawn(source));
                        break;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(poll);
            }
            Err(source) => {
                fatal = Some(PlainFatalServeError::Listener(source));
                break;
            }
        }
    }

    workers.cancel_and_join();
    let report = counters.snapshot(&gate);
    // This executor owns publication of the listening socket and closes it
    // after its original connection workers have all joined.
    drop(listener);
    match fatal {
        None => Ok(report),
        Some(PlainFatalServeError::Listener(source)) => Err(PlainVlessServerServeError::Listener {
            source,
            report: Box::new(report),
        }),
        Some(PlainFatalServeError::WorkerSpawn(source)) => {
            Err(PlainVlessServerServeError::WorkerSpawn {
                source,
                report: Box::new(report),
            })
        }
    }
}

/// Fully validated plaintext VLESS server awaiting its single bind.
pub struct PreparedPlainVlessServer<R, D, S> {
    bind_addr: SocketAddr,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    inbound_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
}

impl<R, D, S> PreparedPlainVlessServer<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Returns the configured listener address validated without binding.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    // A JSON listen port must be nonzero. Tests that discover the actual
    // address from the server can let the single real bind allocate it.
    #[cfg(test)]
    pub(crate) fn bind_ephemeral_for_test(mut self) -> Result<PlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        self.bind_addr.set_port(0);
        self.bind()
    }

    /// Binds the validated listener exactly once.
    ///
    /// # Errors
    /// Returns the platform bind failure.
    pub fn bind(self) -> Result<PlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        let listener =
            TcpListener::bind(self.bind_addr).map_err(PlainVlessServerBuildError::Bind)?;
        Ok(PlainVlessServer {
            listener: TcpInboundListener::new(listener, self.access_control)
                .with_budgets(self.resource_budgets, self.inbound_budget),
            service: self.service,
            policy: self.policy,
        })
    }
}

enum PlainFatalServeError {
    Listener(io::Error),
    WorkerSpawn(io::Error),
}

fn run_plain_connection<R, D, S>(
    socket: TcpStream,
    mut reservation: PlainConnectionReservation,
    service: &VlessTcpService<R, D, S>,
    cancellation: &CancellationToken,
    policy: PlainVlessServerPolicy,
    accepted_at: Instant,
    counters: &PlainRunCounters,
) where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    if cancellation.is_cancelled() {
        counters.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
        return;
    }
    let peer = socket.peer_addr().ok();
    let session = match CancellationAwarePlainSession::new(
        socket,
        cancellation.clone(),
        policy.cancellation_poll(),
        accepted_at,
        policy.handshake_timeout(),
    ) {
        Ok(session) => session,
        Err(error) => {
            counters.handshake_failures.fetch_add(1, Ordering::AcqRel);
            counters.record_handshake_failure(format!(
                "configuring plaintext cancellation polling: {error}"
            ));
            return;
        }
    };
    let dispatch = match service.dispatch_stream_with_cancellation(session, Some(cancellation), peer) {
        Ok(dispatch) => dispatch,
        Err(error) => {
            use crate::PlainVlessTcpServiceError as ServiceError;
            if is_cancelled_handshake(&error, cancellation)
                || crate::plain_vless_tcp::is_network_cancellation(&error)
            {
                counters.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
            } else if let ServiceError::Vless(_) = &error {
                counters.handshake_failures.fetch_add(1, Ordering::AcqRel);
                counters.record_handshake_failure(error.to_string());
            } else {
                counters.dispatch_failures.fetch_add(1, Ordering::AcqRel);
                counters.record_dispatch_failure(error.to_string());
            }
            return;
        }
    };
    let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
        counters.sessions_blocked.fetch_add(1, Ordering::AcqRel);
        reservation.handshake_complete();
        return;
    };
    let (accepted, target) = (*accepted, *target);
    let established = match accepted.send_response() {
        Ok(established) => established,
        Err(error) => {
            if is_cancelled_handshake(&error, cancellation) {
                counters.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
                return;
            }
            counters.handshake_failures.fetch_add(1, Ordering::AcqRel);
            counters.record_handshake_failure(error.to_string());
            return;
        }
    };
    let body_mode = established.body_mode();
    let vision_padding = crate::vless::vision_padding_params(established.vision_padding());
    let mut transport = established.into_inner();
    if let Err(error) = transport.get_mut().finish_handshake() {
        if is_cancelled_handshake(&error, cancellation) {
            counters.handshakes_cancelled.fetch_add(1, Ordering::AcqRel);
        } else {
            counters.handshake_failures.fetch_add(1, Ordering::AcqRel);
            counters.record_handshake_failure(error.to_string());
        }
        return;
    }
    reservation.handshake_complete();
    counters.sessions_started.fetch_add(1, Ordering::AcqRel);
    let (_permit, target) = target.into_parts();
    let result = relay_plain_transport(transport, body_mode, vision_padding, target);
    record_plain_relay_result(result, counters);
}

fn relay_plain_transport(
    transport: VlessTransport<CancellationAwarePlainSession>,
    body_mode: VlessBodyMode,
    vision_padding: weneed_vision_core::PaddingParameters,
    target: TcpStream,
) -> io::Result<AuthenticatedRelayTermination> {
    match (transport, body_mode) {
        (VlessTransport::Plain(session), VlessBodyMode::Plain) => relay_plain_tcp(session, target),
        (VlessTransport::Plain(mut session), VlessBodyMode::Vision { user_id }) => {
            session.surface_retryable_reads();
            relay_encrypted_tcp(
                VisionStream::server_with_options(session, user_id, vision_padding, false),
                target,
            )
        }
        (VlessTransport::Encrypted(mut session), body_mode) => {
            session.get_mut().surface_retryable_reads();
            match body_mode {
                VlessBodyMode::Plain => relay_encrypted_tcp(*session, target),
                VlessBodyMode::Vision { user_id } => relay_encrypted_tcp(
                    VisionStream::server_with_options(*session, user_id, vision_padding, false),
                    target,
                ),
            }
        }
    }
}

fn record_plain_relay_result(
    result: io::Result<AuthenticatedRelayTermination>,
    counters: &PlainRunCounters,
) {
    match result {
        Ok(AuthenticatedRelayTermination::EndOfStream) => {
            counters.sessions_completed.fetch_add(1, Ordering::AcqRel);
        }
        Ok(AuthenticatedRelayTermination::Cancelled) => {
            counters.sessions_cancelled.fetch_add(1, Ordering::AcqRel);
        }
        Err(error) => {
            counters.relay_failures.fetch_add(1, Ordering::AcqRel);
            counters.record_relay_failure(error.to_string());
        }
    }
}

fn is_cancelled_handshake(error: &(dyn Error + 'static), cancellation: &CancellationToken) -> bool {
    if !cancellation.is_cancelled() {
        return false;
    }
    let mut source = Some(error);
    while let Some(error) = source {
        if error.is::<PlainHandshakeCancelled>()
            || error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(
                    <dyn std::error::Error + Send + Sync + 'static>::is::<PlainHandshakeCancelled>,
                )
        {
            return true;
        }
        source = error.source();
    }
    false
}

/// Panic-safe owner for every connection worker started by one serve call.
struct PlainWorkerSet {
    cancellation: CancellationToken,
    counters: Arc<PlainRunCounters>,
    workers: Vec<JoinHandle<()>>,
}

impl PlainWorkerSet {
    fn new(cancellation: CancellationToken, counters: Arc<PlainRunCounters>) -> Self {
        Self {
            cancellation,
            counters,
            workers: Vec::new(),
        }
    }

    fn push(&mut self, worker: JoinHandle<()>) {
        self.workers.push(worker);
    }

    fn reap_finished(&mut self) {
        let mut index = 0;
        while let Some(worker) = self.workers.get(index) {
            if worker.is_finished() {
                let worker = self.workers.swap_remove(index);
                if worker.join().is_err() {
                    self.counters.worker_panics.fetch_add(1, Ordering::AcqRel);
                }
            } else {
                index += 1;
            }
        }
    }

    fn cancel_and_join(&mut self) {
        self.cancellation.cancel();
        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                self.counters.worker_panics.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

impl Drop for PlainWorkerSet {
    fn drop(&mut self) {
        self.cancel_and_join();
    }
}

struct PlainConnectionGate {
    limits: PlainVlessServerPolicy,
    state: Mutex<PlainConnectionGateState>,
    changed: Condvar,
}

#[derive(Default)]
struct PlainConnectionGateState {
    active: usize,
    handshakes: usize,
    peak_active: usize,
    peak_handshakes: usize,
}

fn lock_plain_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl PlainConnectionGate {
    fn new(limits: PlainVlessServerPolicy) -> Self {
        Self {
            limits,
            state: Mutex::new(PlainConnectionGateState::default()),
            changed: Condvar::new(),
        }
    }

    fn wait_for_capacity(&self, cancellation: &CancellationToken) -> bool {
        let mut state = lock_plain_recover(&self.state);
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            if state.active < self.limits.max_active_connections()
                && state.handshakes < self.limits.max_pending_handshakes()
            {
                return true;
            }
            state = match self
                .changed
                .wait_timeout(state, self.limits.cancellation_poll())
            {
                Ok((state, _)) => state,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    fn admit(self: &Arc<Self>) -> PlainConnectionReservation {
        let mut state = lock_plain_recover(&self.state);
        assert!(state.active < self.limits.max_active_connections());
        assert!(state.handshakes < self.limits.max_pending_handshakes());
        state.active += 1;
        state.handshakes += 1;
        state.peak_active = state.peak_active.max(state.active);
        state.peak_handshakes = state.peak_handshakes.max(state.handshakes);
        PlainConnectionReservation {
            gate: Arc::clone(self),
            handshaking: true,
            outer_permit: None,
        }
    }

    fn peaks(&self) -> (usize, usize) {
        let state = lock_plain_recover(&self.state);
        (state.peak_active, state.peak_handshakes)
    }
}

pub struct PlainConnectionReservation {
    gate: Arc<PlainConnectionGate>,
    handshaking: bool,
    outer_permit: Option<crate::connection_budget::InboundSessionPermit>,
}

impl PlainConnectionReservation {
    #[must_use]
    pub fn with_outer_permit(
        mut self,
        permit: Option<crate::connection_budget::InboundSessionPermit>,
    ) -> Self {
        self.outer_permit = permit;
        self
    }
    pub fn handshake_complete(&mut self) {
        if !self.handshaking {
            return;
        }
        let mut state = lock_plain_recover(&self.gate.state);
        debug_assert!(state.handshakes > 0);
        state.handshakes -= 1;
        self.handshaking = false;
        self.gate.changed.notify_all();
        drop(self.outer_permit.take());
    }
}

impl Drop for PlainConnectionReservation {
    fn drop(&mut self) {
        let mut state = lock_plain_recover(&self.gate.state);
        debug_assert!(state.active > 0);
        state.active -= 1;
        if self.handshaking {
            debug_assert!(state.handshakes > 0);
            state.handshakes -= 1;
        }
        self.gate.changed.notify_all();
        drop(self.outer_permit.take());
    }
}

#[derive(Default)]
struct PlainFirstFailures {
    handshake: Option<Box<str>>,
    dispatch: Option<Box<str>>,
    relay: Option<Box<str>>,
}

#[derive(Default)]
pub struct PlainRunCounters {
    accepted_connections: AtomicUsize,
    pub handshake_failures: AtomicUsize,
    pub handshakes_cancelled: AtomicUsize,
    pub dispatch_failures: AtomicUsize,
    pub sessions_started: AtomicUsize,
    pub sessions_completed: AtomicUsize,
    pub sessions_blocked: AtomicUsize,
    pub sessions_cancelled: AtomicUsize,
    pub relay_failures: AtomicUsize,
    worker_panics: AtomicUsize,
    first_failures: Mutex<PlainFirstFailures>,
}

impl PlainRunCounters {
    fn record_first(slot: &mut Option<Box<str>>, failure: String) {
        if slot.is_none() {
            let mut failure = failure;
            failure.truncate(MAX_RECORDED_FAILURE_BYTES);
            *slot = Some(failure.into_boxed_str());
        }
    }

    pub fn record_handshake_failure(&self, failure: String) {
        Self::record_first(
            &mut lock_plain_recover(&self.first_failures).handshake,
            failure,
        );
    }

    pub fn record_dispatch_failure(&self, failure: String) {
        Self::record_first(
            &mut lock_plain_recover(&self.first_failures).dispatch,
            failure,
        );
    }

    pub fn record_relay_failure(&self, failure: String) {
        Self::record_first(&mut lock_plain_recover(&self.first_failures).relay, failure);
    }

    fn snapshot(&self, gate: &PlainConnectionGate) -> PlainVlessServerRunReport {
        let (peak_active_connections, peak_pending_handshakes) = gate.peaks();
        let first_failures = lock_plain_recover(&self.first_failures);
        PlainVlessServerRunReport {
            accepted_connections: self.accepted_connections.load(Ordering::Acquire),
            handshake_failures: self.handshake_failures.load(Ordering::Acquire),
            handshakes_cancelled: self.handshakes_cancelled.load(Ordering::Acquire),
            dispatch_failures: self.dispatch_failures.load(Ordering::Acquire),
            sessions_started: self.sessions_started.load(Ordering::Acquire),
            sessions_completed: self.sessions_completed.load(Ordering::Acquire),
            sessions_blocked: self.sessions_blocked.load(Ordering::Acquire),
            sessions_cancelled: self.sessions_cancelled.load(Ordering::Acquire),
            relay_failures: self.relay_failures.load(Ordering::Acquire),
            worker_panics: self.worker_panics.load(Ordering::Acquire),
            peak_active_connections,
            peak_pending_handshakes,
            first_handshake_failure: first_failures.handshake.clone(),
            first_dispatch_failure: first_failures.dispatch.clone(),
            first_relay_failure: first_failures.relay.clone(),
            execution: RawServerExecution::SyncBounded,
        }
    }
}

#[cfg(test)]
mod cancellation_regressions {
    use super::*;

    #[test]
    fn finished_raw_workers_are_joined_and_panics_counted_once() {
        let counters = Arc::new(PlainRunCounters::default());
        let cancellation = CancellationToken::new();
        let mut workers = PlainWorkerSet::new(cancellation.clone(), Arc::clone(&counters));
        workers.push(thread::spawn(|| {}));
        workers.push(thread::spawn(|| panic!("expected raw worker join control")));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !workers.workers.is_empty() {
            workers.reap_finished();
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert_eq!(counters.worker_panics.load(Ordering::Acquire), 1);
        assert!(!cancellation.is_cancelled());
        workers.reap_finished();
        workers.cancel_and_join();
        assert_eq!(counters.worker_panics.load(Ordering::Acquire), 1);
    }
    use std::sync::mpsc;

    struct CancelOnPrefix {
        session: CancellationAwarePlainSession,
        cancel_after_prefix: bool,
        interrupted_retries: usize,
    }

    impl Read for CancelOnPrefix {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let result = self.session.read(output);
            if matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
                self.interrupted_retries += 1;
                // Bound the original bug's read_exact retry loop so a failing
                // regression does not leave a spinning worker behind.
                if self.interrupted_retries > 1 {
                    return Err(io::Error::other(
                        "read_exact retried handshake cancellation",
                    ));
                }
            }
            if self.cancel_after_prefix && matches!(&result, Ok(n) if *n > 0) {
                self.session.cancellation.cancel();
                self.cancel_after_prefix = false;
            }
            result
        }
    }

    fn cancel_protocol_handshake(partial_header: bool) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let cancellation = CancellationToken::new();
        if partial_header {
            peer.write_all(&[0]).unwrap();
        } else {
            cancellation.cancel();
        }
        let mut reader = CancelOnPrefix {
            session: CancellationAwarePlainSession::new(
                socket,
                cancellation.clone(),
                Duration::from_millis(10),
                Instant::now(),
                None,
            )
            .unwrap(),
            cancel_after_prefix: partial_header,
            interrupted_retries: 0,
        };
        let error = weneed_vless_wire::decode_request(&mut reader).unwrap_err();
        assert!(is_cancelled_handshake(&error, &cancellation));
        assert_eq!(reader.interrupted_retries, 0);
        // A real I/O/validation error must never acquire the cancellation
        // classification merely because the owner subsequently cancelled.
        assert!(!is_cancelled_handshake(
            &io::Error::new(io::ErrorKind::InvalidData, "bad credentials"),
            &cancellation,
        ));
        assert!(!is_cancelled_handshake(
            &io::Error::from(io::ErrorKind::ConnectionAborted),
            &cancellation,
        ));
    }

    #[test]
    fn zero_byte_handshake_cancellation_is_not_retried_by_read_exact() {
        cancel_protocol_handshake(false);
    }

    #[test]
    fn partial_header_handshake_cancellation_is_not_retried_by_read_exact() {
        cancel_protocol_handshake(true);
    }

    #[test]
    fn handshake_deadline_is_absolute_and_removed_after_establishment() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let mut session = CancellationAwarePlainSession::new(
            socket,
            CancellationToken::new(),
            Duration::from_millis(10),
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
            Some(Duration::from_millis(100)),
        )
        .unwrap();
        peer.write_all(b"ready").unwrap();
        let mut byte = [0];
        assert_eq!(
            session.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        session.handshake_started_at = Instant::now();
        session.finish_handshake().unwrap();
        session.handshake_started_at = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(session.read(&mut byte).unwrap(), 1);
        assert_eq!(byte, [b'r']);
    }

    #[test]
    fn cancelled_plain_target_write_retry_does_not_need_downlink_stop() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let error = write_plain_target_retry(
            &mut socket,
            b"never-write",
            &AtomicBool::new(false),
            &cancellation,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn cancelled_plain_client_write_retry_returns_without_peer_stop() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (done, completion) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut writer = PlainSessionWriteHalf {
                stream: socket,
                cancellation,
            };
            let result = write_plain_client_retry(&mut writer, b"never-write", &worker_stop);
            done.send(result.map_err(|error| error.kind())).unwrap();
        });
        let result = completion.recv_timeout(Duration::from_secs(1));
        // Regression cleanup: the old loop exits when stop is raised, but
        // failed to notice its already-cancelled owner by itself.
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        assert_eq!(result.unwrap(), Err(io::ErrorKind::Interrupted));
    }
}
