// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::{CancellationToken, FallbackTargetFlight};
use rustls::{ServerConnection, Stream, StreamOwned};

pub use crate::authenticated_relay::AuthenticatedRelayTermination;
use crate::io::{clear_temporary_deadlines, is_peer_closed_sockopt_error};
use crate::{RuntimeError, TlsRecordBoundary};

/// Upper bound on timeout durations guaranteed to fit in a valid OS `timeval`,
/// so an Apple `EINVAL` from `SO_RCVTIMEO`/`SO_SNDTIMEO` can only mean the peer
/// already tore down the socket rather than an out-of-range timeout argument.
const MAX_PEER_CLOSED_SOCKOPT_POLL: Duration = Duration::from_hours(24);

fn ignore_bounded_peer_closed_sockopt(result: io::Result<()>, poll: Duration) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error)
            if !poll.is_zero()
                && poll <= MAX_PEER_CLOSED_SOCKOPT_POLL
                && is_peer_closed_sockopt_error(&error) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub struct AuthenticatedSession {
    inner: StreamOwned<ServerConnection, TcpStream>,
    tls_record: TlsRecordBoundary,
}

/// Authenticated Reality application I/O with bounded cancellation polling.
///
/// Transient socket timeouts remain internal to this adapter. Application
/// callers see ordinary blocking `Read` and `Write` behavior until the shared
/// cancellation token is set.
pub struct CancellationAwareAuthenticatedSession {
    inner: AuthenticatedSession,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
    surface_retryable_reads: bool,
    handshake_cancellation: bool,
}

#[derive(Debug)]
struct AuthenticatedHandshakeCancelled;

impl std::fmt::Display for AuthenticatedHandshakeCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("authenticated application handshake was cancelled")
    }
}

impl std::error::Error for AuthenticatedHandshakeCancelled {}

/// Single-owner handoff from authenticated blocking application I/O to a
/// transport-aware relay.
///
/// The connection, socket, cancellation token, and polling policy move as one
/// value. The handoff is intentionally not clonable: exactly one relay may
/// consume the authenticated physical connection.
#[must_use = "an authenticated relay handoff owns a live connection"]
pub struct AuthenticatedRelayHandoff {
    connection: ServerConnection,
    client: TcpStream,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
    tls_record: TlsRecordBoundary,
}

impl AuthenticatedRelayHandoff {
    /// Consumes the handoff for a relay that keeps TLS for its entire lifetime.
    ///
    /// Owners that may enter Direct must use [`Self::into_record_bounded_parts`]
    /// to preserve a partially read TLS record's boundary state.
    #[must_use]
    pub fn into_parts(self) -> (ServerConnection, TcpStream, CancellationToken, Duration) {
        (
            self.connection,
            self.client,
            self.cancellation,
            self.cancellation_poll,
        )
    }

    /// Consumes the handoff while retaining the exact TLS input position.
    ///
    /// A previous blocking write may have read part of the next TLS record.
    /// Its prefix remains inside Rustls; the limiter travels with that state
    /// so the next owner can complete the record before accepting Direct.
    #[must_use]
    pub fn into_record_bounded_parts(
        self,
    ) -> (
        ServerConnection,
        TcpStream,
        CancellationToken,
        Duration,
        TlsRecordBoundary,
    ) {
        (
            self.connection,
            self.client,
            self.cancellation,
            self.cancellation_poll,
            self.tls_record,
        )
    }
}

impl AuthenticatedSession {
    pub(crate) fn new(
        connection: ServerConnection,
        socket: TcpStream,
    ) -> Result<Self, RuntimeError> {
        clear_temporary_deadlines(&socket)?;
        Ok(Self {
            inner: StreamOwned::new(connection, socket),
            tls_record: TlsRecordBoundary::default(),
        })
    }

    #[must_use]
    pub fn into_parts(self) -> (ServerConnection, TcpStream) {
        (self.inner.conn, self.inner.sock)
    }

    /// Returns the TLS application protocol negotiated during the Reality handshake.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.conn.alpn_protocol()
    }

    /// Shuts down the authenticated session's underlying TCP socket.
    ///
    /// # Errors
    ///
    /// Returns the operating-system socket error when shutdown fails.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.sock.shutdown(how)
    }

    /// Converts this raw handoff into portable cancellation-aware application
    /// I/O owned by a server supervisor.
    ///
    /// This does not retain handshake deadlines. It installs only the supplied
    /// polling interval, retries ordinary timeout/interruption errors
    /// internally, and surfaces `Interrupted` once `cancellation` is set.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a zero polling interval or the platform
    /// socket error while installing read/write timeouts.
    pub fn with_cancellation_poll(
        self,
        cancellation: CancellationToken,
        poll: Duration,
    ) -> io::Result<CancellationAwareAuthenticatedSession> {
        if poll.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "authenticated I/O cancellation poll must be non-zero",
            ));
        }
        ignore_bounded_peer_closed_sockopt(self.inner.sock.set_read_timeout(Some(poll)), poll)?;
        if let Err(error) =
            ignore_bounded_peer_closed_sockopt(self.inner.sock.set_write_timeout(Some(poll)), poll)
        {
            let _ignored = self.inner.sock.set_read_timeout(None);
            return Err(error);
        }
        Ok(CancellationAwareAuthenticatedSession {
            inner: self,
            cancellation,
            cancellation_poll: poll,
            surface_retryable_reads: false,
            handshake_cancellation: false,
        })
    }
}

impl Read for AuthenticatedSession {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        Stream::new(
            &mut self.inner.conn,
            &mut self.tls_record.reader(&mut self.inner.sock),
        )
        .read(output)
    }
}

impl Write for AuthenticatedSession {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        Stream::new(
            &mut self.inner.conn,
            &mut self.tls_record.reader(&mut self.inner.sock),
        )
        .write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        Stream::new(
            &mut self.inner.conn,
            &mut self.tls_record.reader(&mut self.inner.sock),
        )
        .flush()
    }
}

impl CancellationAwareAuthenticatedSession {
    /// Selects non-retryable, typed cancellation while a protocol handshake
    /// uses `read_exact`/`write_all`, which retry ordinary `Interrupted` errors.
    /// Disable this after establishment to restore the default I/O contract.
    pub fn set_handshake_cancellation(&mut self, enabled: bool) {
        self.handshake_cancellation = enabled;
    }

    /// Recognizes only this adapter's explicit handshake cancellation marker,
    /// including when a protocol layer preserved it in an error source chain.
    #[must_use]
    pub fn is_handshake_cancellation(error: &(dyn std::error::Error + 'static)) -> bool {
        let mut source = Some(error);
        while let Some(error) = source {
            if error.is::<AuthenticatedHandshakeCancelled>()
                || error
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::get_ref)
                    .is_some_and(
                        <dyn std::error::Error + Send + Sync + 'static>::is::<
                            AuthenticatedHandshakeCancelled,
                        >,
                    )
            {
                return true;
            }
            source = error.source();
        }
        false
    }

    /// Makes socket polling timeouts visible to a synchronization adapter.
    ///
    /// The default remains ordinary blocking application I/O. This switch is
    /// used only after VLESS encryption handshake/header completion so a
    /// mutex-protected duplex record layer can yield between directions.
    pub fn surface_retryable_reads(&mut self) {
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

    /// Borrows the owning server's cancellation token for independently
    /// driven relay directions, including after the opposite direction EOF.
    #[must_use]
    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// Returns the TLS application protocol negotiated during the Reality handshake.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }

    /// Shuts down the underlying authenticated TCP connection.
    ///
    /// # Errors
    ///
    /// Returns the operating-system socket error when shutdown fails.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    /// Sends the TLS close notification, flushes it, and half-closes the
    /// authenticated socket's write direction.
    ///
    /// # Errors
    ///
    /// Returns a cancellation, TLS write, flush, or socket shutdown error.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.inner.inner.conn.send_close_notify();
        self.flush()?;
        self.inner.shutdown(Shutdown::Write)
    }

    /// Transfers this authenticated connection to one custom relay owner.
    ///
    /// The application-stage polling timeouts are removed before ownership is
    /// transferred. The returned cancellation token and poll interval remain
    /// mandatory lifecycle inputs; consuming the handoff does not authorize a
    /// reconnect, retry, or second owner.
    ///
    /// # Errors
    ///
    /// Returns the platform error while clearing temporary socket deadlines.
    pub fn into_relay_handoff(self) -> Result<AuthenticatedRelayHandoff, RuntimeError> {
        let Self {
            inner,
            cancellation,
            cancellation_poll,
            surface_retryable_reads: _,
            handshake_cancellation: _,
        } = self;
        let AuthenticatedSession { inner, tls_record } = inner;
        let (connection, client) = (inner.conn, inner.sock);
        clear_temporary_deadlines(&client)?;
        Ok(AuthenticatedRelayHandoff {
            connection,
            client,
            cancellation,
            cancellation_poll,
            tls_record,
        })
    }

    /// Relays authenticated plaintext to one already-connected TCP target.
    ///
    /// The relay keeps one owner for the Rustls state, uses fixed-size buffers,
    /// preserves independent half-closes, and polls the existing cancellation
    /// token without introducing reconnect or replay behavior.
    ///
    /// # Errors
    ///
    /// Returns a socket, polling, TLS, or truncated-client-stream error. A
    /// cancellation request is reported as a normal typed termination.
    pub fn relay_tcp(
        self,
        target: TcpStream,
    ) -> Result<AuthenticatedRelayTermination, RuntimeError> {
        let Self {
            inner,
            cancellation,
            cancellation_poll,
            surface_retryable_reads: _,
            handshake_cancellation: _,
        } = self;
        let (connection, client) = inner.into_parts();
        crate::authenticated_relay::relay_tcp(
            connection,
            client,
            target,
            cancellation,
            cancellation_poll,
        )
    }

    fn check_cancellation(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            if self.handshake_cancellation {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    AuthenticatedHandshakeCancelled,
                ))
            } else {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "authenticated Reality session was cancelled",
                ))
            }
        } else {
            Ok(())
        }
    }
}

impl Read for CancellationAwareAuthenticatedSession {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            self.check_cancellation()?;
            match self.inner.read(output) {
                Err(error)
                    if super::io::is_retryable_io(&error) && !self.surface_retryable_reads => {}
                result => return result,
            }
        }
    }
}

impl Write for CancellationAwareAuthenticatedSession {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        loop {
            self.check_cancellation()?;
            match self.inner.write(input) {
                Err(error) if super::io::is_retryable_io(&error) => {}
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.check_cancellation()?;
            match self.inner.flush() {
                Err(error) if super::io::is_retryable_io(&error) => {}
                result => return result,
            }
        }
    }
}

/// Monotonic refreshing idle bound for draining `target -> client` after the
/// fallback client sends TCP FIN (clean EOF). Active response chunks from
/// `target` refresh the timer so legitimate half-closed downloads are not
/// truncated, while silent half-open `dest` servers are reclaimed after 3s.
pub const FALLBACK_POST_CLIENT_EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Monotonic bidirectional idle timeout for unauthenticated REALITY `dest`
/// fallback relays. Any byte transferred in either direction refreshes the timer;
/// completely silent connections are closed after 120 seconds to reclaim active
/// listener slots without deviating from mainstream HTTPS/H2 keep-alive lifespans.
pub const FALLBACK_BIDIRECTIONAL_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct FallbackSession {
    pub(crate) target_to_client: FallbackTargetFlight<TcpStream>,
    pub(crate) client_reader: TcpStream,
    pub(crate) client_writer: TcpStream,
    pub(crate) target_writer: TcpStream,
    pub(crate) cancellation: CancellationToken,
    pub(crate) cancellation_poll: Duration,
    pub(crate) post_client_eof_drain_timeout: Duration,
    pub(crate) bidirectional_idle_timeout: Duration,
    pub(crate) target_reservation: Option<Box<dyn Send + Sync>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FallbackRelayTermination {
    EndOfStream,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectionTermination {
    EndOfStream,
    Cancelled,
    StoppedByPeer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelayDirection {
    ClientToTarget,
    TargetToClient,
}

trait RelayThreadSpawner {
    fn spawn<'scope, F>(
        &mut self,
        scope: &'scope thread::Scope<'scope, '_>,
        operation: &'static str,
        task: F,
    ) -> Result<(), RuntimeError>
    where
        F: FnOnce() + Send + 'scope;
}

struct SystemRelayThreadSpawner;

impl RelayThreadSpawner for SystemRelayThreadSpawner {
    fn spawn<'scope, F>(
        &mut self,
        scope: &'scope thread::Scope<'scope, '_>,
        operation: &'static str,
        task: F,
    ) -> Result<(), RuntimeError>
    where
        F: FnOnce() + Send + 'scope,
    {
        thread::Builder::new()
            .spawn_scoped(scope, task)
            .map_err(|error| RuntimeError::io(operation, error))?;
        Ok(())
    }
}

impl FallbackSession {
    pub(crate) fn new(
        target_to_client: FallbackTargetFlight<TcpStream>,
        client_reader: TcpStream,
        client_writer: TcpStream,
        target_writer: TcpStream,
        cancellation_poll: Duration,
    ) -> Result<Self, RuntimeError> {
        if cancellation_poll.is_zero() {
            return Err(RuntimeError::InvalidPolicy(
                "fallback relay cancellation poll interval must be non-zero",
            ));
        }
        clear_temporary_deadlines(target_to_client.reader().live_reader())?;
        clear_temporary_deadlines(&client_reader)?;
        clear_temporary_deadlines(&client_writer)?;
        clear_temporary_deadlines(&target_writer)?;
        let cancellation = target_to_client.lifetime().cancellation().clone();
        Ok(Self {
            target_to_client,
            client_reader,
            client_writer,
            target_writer,
            cancellation,
            cancellation_poll,
            post_client_eof_drain_timeout: FALLBACK_POST_CLIENT_EOF_DRAIN_TIMEOUT,
            bidirectional_idle_timeout: FALLBACK_BIDIRECTIONAL_IDLE_TIMEOUT,
            target_reservation: None,
        })
    }

    #[must_use]
    pub const fn with_post_client_eof_drain_timeout(mut self, timeout: Duration) -> Self {
        self.post_client_eof_drain_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_bidirectional_idle_timeout(mut self, timeout: Duration) -> Self {
        self.bidirectional_idle_timeout = timeout;
        self
    }

    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// Relays both fallback directions until both peers half-close or the
    /// connection cancellation token is set.
    ///
    /// # Errors
    ///
    /// Returns a [`RuntimeError`] for socket setup, relay I/O, or worker panic
    /// failures. A requested cancellation is reported as a normal termination.
    pub fn relay(self) -> Result<FallbackRelayTermination, RuntimeError> {
        self.relay_with_spawner(&mut SystemRelayThreadSpawner)
    }

    fn relay_with_spawner<S>(
        self,
        spawner: &mut S,
    ) -> Result<FallbackRelayTermination, RuntimeError>
    where
        S: RelayThreadSpawner,
    {
        let Self {
            target_reservation: _target_reservation,
            mut target_to_client,
            mut client_reader,
            mut client_writer,
            mut target_writer,
            cancellation,
            cancellation_poll,
            post_client_eof_drain_timeout,
            bidirectional_idle_timeout,
        } = self;

        configure_relay_timeouts(
            target_to_client.reader().live_reader(),
            &client_reader,
            &client_writer,
            &target_writer,
            cancellation_poll,
        )?;

        let client_control =
            Arc::new(client_reader.try_clone().map_err(|error| {
                RuntimeError::io("cloning fallback client control socket", error)
            })?);
        let target_control =
            Arc::new(target_writer.try_clone().map_err(|error| {
                RuntimeError::io("cloning fallback target control socket", error)
            })?);
        let stopped = Arc::new(AtomicBool::new(false));
        let last_activity = Arc::new(Mutex::new(Instant::now()));

        let shared = RelaySharedControl {
            cancellation,
            stopped,
            client_control,
            target_control,
            last_activity,
        };

        thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();

            spawn_relay_direction(
                spawner,
                scope,
                sender.clone(),
                RelayDirection::TargetToClient,
                &mut target_to_client,
                &mut client_writer,
                shared.clone(),
            )?;
            if let Err(error) = spawn_relay_direction(
                spawner,
                scope,
                sender,
                RelayDirection::ClientToTarget,
                &mut client_reader,
                &mut target_writer,
                shared.clone(),
            ) {
                stop_relay(&shared.stopped, &shared.client_control, &shared.target_control);
                return Err(error);
            }

            let Some(first) = receive_direction_until_idle(
                &receiver,
                &shared,
                bidirectional_idle_timeout,
            )?
            else {
                return reap_stopped_pair(&receiver, &shared);
            };
            let second = finish_second_direction(
                first,
                &receiver,
                &shared,
                post_client_eof_drain_timeout,
                bidirectional_idle_timeout,
            )?;
            Ok(combine_direction_results(first, second))
        })
    }
}

fn finish_second_direction(
    first: (RelayDirection, DirectionTermination),
    receiver: &mpsc::Receiver<(RelayDirection, Result<DirectionTermination, RuntimeError>)>,
    shared: &RelaySharedControl,
    post_client_eof_drain_timeout: Duration,
    bidirectional_idle_timeout: Duration,
) -> Result<(RelayDirection, DirectionTermination), RuntimeError> {
    if first == (RelayDirection::ClientToTarget, DirectionTermination::EndOfStream) {
        // Anchor the post-EOF idle window at client EOF so pre-EOF silence never
        // shortens the drain budget, while ongoing `target -> client` chunks keep
        // refreshing `last_activity` without truncating half-closed responses.
        touch_activity(&shared.last_activity);
        if let Some(second) =
            receive_direction_until_idle(receiver, shared, post_client_eof_drain_timeout)?
        {
            return Ok(second);
        }
        return match receive_direction_result(receiver) {
            Ok(second) => Ok(second),
            Err(err @ RuntimeError::RelayThreadPanicked(_)) => Err(err),
            Err(_) => Ok((
                RelayDirection::TargetToClient,
                DirectionTermination::StoppedByPeer,
            )),
        };
    }
    if let Some(second) = receive_direction_until_idle(receiver, shared, bidirectional_idle_timeout)?
    {
        return Ok(second);
    }
    match receive_direction_result(receiver) {
        Ok(done) => Ok(done),
        Err(err @ RuntimeError::RelayThreadPanicked(_)) => Err(err),
        Err(_) => Ok((other_direction(first.0), DirectionTermination::StoppedByPeer)),
    }
}

#[derive(Clone)]
struct RelaySharedControl {
    cancellation: CancellationToken,
    stopped: Arc<AtomicBool>,
    client_control: Arc<TcpStream>,
    target_control: Arc<TcpStream>,
    last_activity: Arc<Mutex<Instant>>,
}

fn touch_activity(last_activity: &Mutex<Instant>) {
    let mut guard = last_activity
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Instant::now();
}

const fn other_direction(direction: RelayDirection) -> RelayDirection {
    match direction {
        RelayDirection::ClientToTarget => RelayDirection::TargetToClient,
        RelayDirection::TargetToClient => RelayDirection::ClientToTarget,
    }
}

fn receive_direction_until_idle(
    receiver: &mpsc::Receiver<(RelayDirection, Result<DirectionTermination, RuntimeError>)>,
    shared: &RelaySharedControl,
    idle_timeout: Duration,
) -> Result<Option<(RelayDirection, DirectionTermination)>, RuntimeError> {
    loop {
        let last = *shared
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed = last.elapsed();
        let Some(remaining) = idle_timeout.checked_sub(elapsed) else {
            stop_relay(&shared.stopped, &shared.client_control, &shared.target_control);
            return Ok(None);
        };
        if remaining.is_zero() {
            stop_relay(&shared.stopped, &shared.client_control, &shared.target_control);
            return Ok(None);
        }
        match receiver.recv_timeout(remaining) {
            Ok((direction, result)) => return result.map(|term| Some((direction, term))),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let latest = *shared
                    .last_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if latest.elapsed() >= idle_timeout {
                    stop_relay(&shared.stopped, &shared.client_control, &shared.target_control);
                    return Ok(None);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(RuntimeError::RelayThreadPanicked(
                    "unknown fallback direction",
                ));
            }
        }
    }
}

fn reap_stopped_pair(
    receiver: &mpsc::Receiver<(RelayDirection, Result<DirectionTermination, RuntimeError>)>,
    shared: &RelaySharedControl,
) -> Result<FallbackRelayTermination, RuntimeError> {
    let mut cancelled = shared.cancellation.is_cancelled();
    for _ in 0..2 {
        match receive_direction_result(receiver) {
            Ok((_, DirectionTermination::Cancelled)) => cancelled = true,
            Err(err @ RuntimeError::RelayThreadPanicked(_)) => return Err(err),
            Ok(_) | Err(_) => {}
        }
    }
    Ok(if cancelled {
        FallbackRelayTermination::Cancelled
    } else {
        FallbackRelayTermination::EndOfStream
    })
}

fn spawn_relay_direction<'scope, R, S>(
    spawner: &mut S,
    scope: &'scope thread::Scope<'scope, '_>,
    sender: mpsc::Sender<(RelayDirection, Result<DirectionTermination, RuntimeError>)>,
    direction: RelayDirection,
    reader: &'scope mut R,
    writer: &'scope mut TcpStream,
    shared: RelaySharedControl,
) -> Result<(), RuntimeError>
where
    R: Read + Send + 'scope,
    S: RelayThreadSpawner,
{
    spawner.spawn(scope, direction.spawn_operation(), move || {
        let result = catch_unwind(AssertUnwindSafe(|| {
            relay_direction(direction, reader, writer, &shared)
        }))
        .unwrap_or_else(|_| {
            stop_relay(
                &shared.stopped,
                &shared.client_control,
                &shared.target_control,
            );
            Err(RuntimeError::RelayThreadPanicked(direction.as_str()))
        });
        if result.is_err() {
            stop_relay(
                &shared.stopped,
                &shared.client_control,
                &shared.target_control,
            );
        }
        let _ignored = sender.send((direction, result));
    })
}

fn relay_direction<R: Read>(
    direction: RelayDirection,
    reader: &mut R,
    writer: &mut TcpStream,
    shared: &RelaySharedControl,
) -> Result<DirectionTermination, RuntimeError> {
    let cancellation = &shared.cancellation;
    let stopped = &shared.stopped;
    let client_control = &shared.client_control;
    let target_control = &shared.target_control;
    let last_activity = &shared.last_activity;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        if cancellation.is_cancelled() {
            stop_relay(stopped, client_control, target_control);
            return Ok(DirectionTermination::Cancelled);
        }
        if stopped.load(Ordering::Acquire) {
            return Ok(DirectionTermination::StoppedByPeer);
        }

        let read = match reader.read(&mut buffer) {
            Ok(0) => {
                if cancellation.is_cancelled() {
                    stop_relay(stopped, client_control, target_control);
                    return Ok(DirectionTermination::Cancelled);
                }
                if stopped.load(Ordering::Acquire) {
                    return Ok(DirectionTermination::StoppedByPeer);
                }
                if let Err(error) = writer.shutdown(Shutdown::Write) {
                    if cancellation.is_cancelled() {
                        stop_relay(stopped, client_control, target_control);
                        return Ok(DirectionTermination::Cancelled);
                    }
                    if stopped.load(Ordering::Acquire) {
                        return Ok(DirectionTermination::StoppedByPeer);
                    }
                    if error.kind() != io::ErrorKind::NotConnected {
                        return Err(RuntimeError::io(direction.shutdown_operation(), error));
                    }
                }
                return Ok(DirectionTermination::EndOfStream);
            }
            Ok(read) => {
                touch_activity(last_activity);
                read
            }
            Err(error) if super::io::is_retryable_io(&error) => continue,
            Err(_error) if cancellation.is_cancelled() => {
                stop_relay(stopped, client_control, target_control);
                return Ok(DirectionTermination::Cancelled);
            }
            Err(_error) if stopped.load(Ordering::Acquire) => {
                return Ok(DirectionTermination::StoppedByPeer);
            }
            Err(error) => return Err(RuntimeError::io(direction.read_operation(), error)),
        };

        let Some(chunk) = buffer.get(..read) else {
            return Err(RuntimeError::io(
                direction.read_operation(),
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "relay socket read exceeded buffer capacity",
                ),
            ));
        };
        if let Some(termination) = write_relay_all(
            writer,
            chunk,
            direction,
            cancellation,
            stopped,
            last_activity,
        )? {
            if termination == DirectionTermination::Cancelled {
                stop_relay(stopped, client_control, target_control);
            }
            return Ok(termination);
        }
    }
}

fn write_relay_all<W: Write>(
    writer: &mut W,
    mut pending: &[u8],
    direction: RelayDirection,
    cancellation: &CancellationToken,
    stopped: &AtomicBool,
    last_activity: &Mutex<Instant>,
) -> Result<Option<DirectionTermination>, RuntimeError> {
    while !pending.is_empty() {
        if cancellation.is_cancelled() {
            return Ok(Some(DirectionTermination::Cancelled));
        }
        if stopped.load(Ordering::Acquire) {
            return Ok(Some(DirectionTermination::StoppedByPeer));
        }
        match writer.write(pending) {
            Ok(0) => {
                return Err(RuntimeError::io(
                    direction.write_operation(),
                    io::Error::new(io::ErrorKind::WriteZero, "relay socket write returned zero"),
                ));
            }
            Ok(written) => {
                touch_activity(last_activity);
                pending = pending.get(written..).ok_or_else(|| {
                    RuntimeError::io(
                        direction.write_operation(),
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "relay socket write exceeded pending slice",
                        ),
                    )
                })?;
            }
            Err(error) if super::io::is_retryable_io(&error) => {}
            Err(_error) if stopped.load(Ordering::Acquire) => {
                return Ok(Some(DirectionTermination::StoppedByPeer));
            }
            Err(error) => return Err(RuntimeError::io(direction.write_operation(), error)),
        }
    }
    Ok(None)
}

fn configure_relay_timeouts(
    target_reader: &TcpStream,
    client_reader: &TcpStream,
    client_writer: &TcpStream,
    target_writer: &TcpStream,
    cancellation_poll: Duration,
) -> Result<(), RuntimeError> {
    ignore_bounded_peer_closed_sockopt(
        target_reader.set_read_timeout(Some(cancellation_poll)),
        cancellation_poll,
    )
    .map_err(|error| RuntimeError::io("setting fallback target read poll", error))?;
    ignore_bounded_peer_closed_sockopt(
        client_reader.set_read_timeout(Some(cancellation_poll)),
        cancellation_poll,
    )
    .map_err(|error| RuntimeError::io("setting fallback client read poll", error))?;
    ignore_bounded_peer_closed_sockopt(
        client_writer.set_write_timeout(Some(cancellation_poll)),
        cancellation_poll,
    )
    .map_err(|error| RuntimeError::io("setting fallback client write poll", error))?;
    ignore_bounded_peer_closed_sockopt(
        target_writer.set_write_timeout(Some(cancellation_poll)),
        cancellation_poll,
    )
    .map_err(|error| RuntimeError::io("setting fallback target write poll", error))
}

fn receive_direction_result(
    receiver: &mpsc::Receiver<(RelayDirection, Result<DirectionTermination, RuntimeError>)>,
) -> Result<(RelayDirection, DirectionTermination), RuntimeError> {
    let (direction, result) = receiver
        .recv()
        .map_err(|_| RuntimeError::RelayThreadPanicked("unknown fallback direction"))?;
    result.map(|termination| (direction, termination))
}

fn combine_direction_results(
    first: (RelayDirection, DirectionTermination),
    second: (RelayDirection, DirectionTermination),
) -> FallbackRelayTermination {
    debug_assert_ne!(first.0, second.0);
    if matches!(first.1, DirectionTermination::Cancelled)
        || matches!(second.1, DirectionTermination::Cancelled)
    {
        FallbackRelayTermination::Cancelled
    } else {
        FallbackRelayTermination::EndOfStream
    }
}

fn stop_relay(stopped: &AtomicBool, client: &TcpStream, target: &TcpStream) {
    stopped.store(true, Ordering::Release);
    let _ignored = client.shutdown(Shutdown::Both);
    let _ignored = target.shutdown(Shutdown::Both);
}

impl RelayDirection {
    const fn spawn_operation(self) -> &'static str {
        match self {
            Self::ClientToTarget => "spawning client-to-target fallback relay",
            Self::TargetToClient => "spawning target-to-client fallback relay",
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::ClientToTarget => "client-to-target fallback relay",
            Self::TargetToClient => "target-to-client fallback relay",
        }
    }

    const fn read_operation(self) -> &'static str {
        match self {
            Self::ClientToTarget => "reading fallback client stream",
            Self::TargetToClient => "reading fallback target stream",
        }
    }

    const fn write_operation(self) -> &'static str {
        match self {
            Self::ClientToTarget => "writing fallback target stream",
            Self::TargetToClient => "writing fallback client stream",
        }
    }

    const fn shutdown_operation(self) -> &'static str {
        match self {
            Self::ClientToTarget => "half-closing fallback target stream",
            Self::TargetToClient => "half-closing fallback client stream",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use weneed_reality_server_flight::{FlightLifetime, FlightLimits, UndecidedTargetFlight};

    use super::*;

    #[test]
    fn authenticated_handoff_preserves_partial_tls_header_position() {
        let (socket, _peer) = tcp_pair();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let mut session =
            AuthenticatedSession::new(ServerConnection::new(Arc::new(config)).unwrap(), socket)
                .unwrap();
        // This fixture checks transport ownership only. Authentication itself
        // remains the server runtime's responsibility before creating a session.
        let wire = b"\x17\x03\x03\x00\x04dataRAW";
        let mut prefix = io::Cursor::new(&wire[..2]);
        assert_eq!(
            session
                .inner
                .conn
                .read_tls(&mut session.tls_record.reader(&mut prefix))
                .unwrap(),
            2
        );
        assert!(!session.tls_record.is_at_record_boundary());
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let handoff = session.into_relay_handoff().unwrap();
        let (mut connection, _socket, _, _, mut boundary) = handoff.into_record_bounded_parts();
        assert!(!boundary.is_at_record_boundary());
        let mut remaining = io::Cursor::new(&wire[2..]);
        while !boundary.is_at_record_boundary() {
            assert!(
                connection
                    .read_tls(&mut boundary.reader(&mut remaining))
                    .unwrap()
                    > 0
            );
        }
        assert_eq!(remaining.position(), 7);
        let mut raw = Vec::new();
        remaining.read_to_end(&mut raw).unwrap();
        assert_eq!(raw, b"RAW");
    }

    struct HandshakeCancelReader {
        session: CancellationAwareAuthenticatedSession,
        prefix_pending: bool,
        interrupted_retries: usize,
    }

    impl Read for HandshakeCancelReader {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.prefix_pending && !output.is_empty() {
                self.prefix_pending = false;
                output[0] = 0;
                self.session.cancellation.cancel();
                return Ok(1);
            }
            let result = self.session.read(output);
            if matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
                self.interrupted_retries += 1;
                if self.interrupted_retries > 1 {
                    return Err(io::Error::other(
                        "read_exact retried handshake cancellation",
                    ));
                }
            }
            result
        }
    }

    fn handshake_cancellation_mode(partial_prefix: bool) {
        let (socket, _peer) = tcp_pair();
        // No TLS I/O occurs in this controlled check: the cancellation branch
        // runs before entering rustls. The application I/O adapter is real.
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let raw =
            AuthenticatedSession::new(ServerConnection::new(Arc::new(config)).unwrap(), socket)
                .unwrap();
        let cancellation = CancellationToken::new();
        let mut session = raw
            .with_cancellation_poll(cancellation.clone(), Duration::from_millis(10))
            .unwrap();
        session.set_handshake_cancellation(true);
        if !partial_prefix {
            cancellation.cancel();
        }
        let mut reader = HandshakeCancelReader {
            session,
            prefix_pending: partial_prefix,
            interrupted_retries: 0,
        };
        let error = reader.read_exact(&mut [0; 2]).unwrap_err();
        assert!(CancellationAwareAuthenticatedSession::is_handshake_cancellation(&error));
        assert_eq!(reader.interrupted_retries, 0);
        let error = reader.session.write_all(b"response").unwrap_err();
        assert!(CancellationAwareAuthenticatedSession::is_handshake_cancellation(&error));
        assert!(
            !CancellationAwareAuthenticatedSession::is_handshake_cancellation(&io::Error::from(
                io::ErrorKind::ConnectionAborted
            ),)
        );
        assert!(
            !CancellationAwareAuthenticatedSession::is_handshake_cancellation(&io::Error::from(
                io::ErrorKind::InvalidData
            ),)
        );
        reader.session.set_handshake_cancellation(false);
        assert_eq!(
            reader.session.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn handshake_cancellation_mode_ends_zero_byte_read_exact_without_retries() {
        handshake_cancellation_mode(false);
    }

    #[test]
    fn handshake_cancellation_mode_ends_partial_read_exact_and_preserves_default() {
        handshake_cancellation_mode(true);
    }

    struct FailSecondRelayThreadSpawner {
        attempts: usize,
    }

    impl RelayThreadSpawner for FailSecondRelayThreadSpawner {
        fn spawn<'scope, F>(
            &mut self,
            scope: &'scope thread::Scope<'scope, '_>,
            operation: &'static str,
            task: F,
        ) -> Result<(), RuntimeError>
        where
            F: FnOnce() + Send + 'scope,
        {
            self.attempts += 1;
            if self.attempts == 2 {
                return Err(RuntimeError::io(
                    operation,
                    io::Error::other("injected second relay thread spawn failure"),
                ));
            }
            SystemRelayThreadSpawner.spawn(scope, operation, task)
        }
    }

    struct ShortWriter {
        bytes: Vec<u8>,
        maximum_write: usize,
    }

    struct InterruptedWriter {
        bytes: Vec<u8>,
        interrupted: bool,
    }

    impl Write for ShortWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let written = input.len().min(self.maximum_write);
            self.bytes.extend_from_slice(&input[..written]);
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Write for InterruptedWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.bytes.extend_from_slice(input);
            Ok(input.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback test listener");
        let peer = TcpStream::connect(listener.local_addr().expect("listener local addr"))
            .expect("connect loopback test peer");
        let runtime = listener.accept().expect("accept loopback test peer").0;
        // Disable Nagle so macOS/BSD 100 ms delayed ACK never stalls small loopback test writes/FINs.
        runtime
            .set_nodelay(true)
            .expect("disable Nagle on loopback runtime socket");
        peer.set_nodelay(true)
            .expect("disable Nagle on loopback peer socket");
        (runtime, peer)
    }

    fn fallback_session(
        cancellation: CancellationToken,
        observed_prefix: &[u8],
        poll: Duration,
    ) -> (FallbackSession, TcpStream, TcpStream) {
        let (runtime_client, client_peer) = tcp_pair();
        let (runtime_target, target_peer) = tcp_pair();
        runtime_target
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();

        let start = Instant::now();
        let lifetime = FlightLifetime::new(start + Duration::from_secs(2), cancellation);
        let limits = FlightLimits::new(128 * 1024, 32, 16 * 1024, 4096).unwrap();
        let mut observation = UndecidedTargetFlight::new(limits, lifetime);
        if !observed_prefix.is_empty() {
            observation.ingest_at(start, observed_prefix).unwrap();
        }

        let client_writer = runtime_client.try_clone().unwrap();
        let target_writer = runtime_target.try_clone().unwrap();
        let fallback = observation.into_fallback_at(start, runtime_target).unwrap();
        let session =
            FallbackSession::new(fallback, runtime_client, client_writer, target_writer, poll)
                .unwrap();
        (session, client_peer, target_peer)
    }

    #[test]
    fn handoff_clears_the_target_observation_deadline() {
        let (session, _client, _target) = fallback_session(
            CancellationToken::new(),
            &[0x16, 0x03],
            Duration::from_millis(20),
        );
        assert_eq!(
            session
                .target_to_client
                .reader()
                .live_reader()
                .read_timeout()
                .unwrap(),
            None
        );
    }

    #[test]
    fn relay_preserves_the_prefix_and_both_half_closes() {
        let prefix = [0x16, 0x03];
        let live_downstream = b"target-live-suffix";
        let upstream = b"client-upstream";
        let (session, mut client_peer, mut target_peer) =
            fallback_session(CancellationToken::new(), &prefix, Duration::from_millis(20));
        client_peer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        target_peer
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let relay = thread::spawn(move || session.relay());
        client_peer.write_all(upstream).unwrap();
        client_peer.shutdown(Shutdown::Write).unwrap();
        target_peer.write_all(live_downstream).unwrap();
        target_peer.shutdown(Shutdown::Write).unwrap();

        let mut received_downstream = Vec::new();
        client_peer.read_to_end(&mut received_downstream).unwrap();
        let mut received_upstream = Vec::new();
        target_peer.read_to_end(&mut received_upstream).unwrap();

        assert_eq!(
            received_downstream,
            [prefix.as_slice(), live_downstream].concat()
        );
        assert_eq!(received_upstream, upstream);
        assert_eq!(
            relay.join().unwrap().unwrap(),
            FallbackRelayTermination::EndOfStream
        );
    }

    #[test]
    fn relay_cancellation_interrupts_silent_peers() {
        let cancellation = CancellationToken::new();
        let (session, _client_peer, _target_peer) =
            fallback_session(cancellation.clone(), &[], Duration::from_millis(20));
        let started = Instant::now();
        let relay = thread::spawn(move || session.relay());
        thread::sleep(Duration::from_millis(60));
        cancellation.cancel();

        assert_eq!(
            relay.join().unwrap().unwrap(),
            FallbackRelayTermination::Cancelled
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn second_relay_thread_spawn_failure_stops_the_first_direction() {
        let cancellation = CancellationToken::new();
        let (session, client_peer, target_peer) =
            fallback_session(cancellation.clone(), &[], Duration::from_millis(20));
        let (report_sender, report_receiver) = mpsc::sync_channel(1);
        let relay = thread::spawn(move || {
            let mut spawner = FailSecondRelayThreadSpawner { attempts: 0 };
            let started = Instant::now();
            let result = session.relay_with_spawner(&mut spawner);
            let _ignored = report_sender.send((spawner.attempts, started.elapsed(), result));
        });

        let (attempts, elapsed, result) = match report_receiver.recv_timeout(Duration::from_secs(1))
        {
            Ok(report) => report,
            Err(error) => {
                cancellation.cancel();
                let _ignored = client_peer.shutdown(Shutdown::Both);
                let _ignored = target_peer.shutdown(Shutdown::Both);
                relay.join().unwrap();
                panic!("second-spawn cleanup did not release the first direction: {error}");
            }
        };
        relay.join().unwrap();

        assert_eq!(attempts, 2);
        assert!(elapsed < Duration::from_secs(1));
        let error = result.unwrap_err();
        match error {
            RuntimeError::Io { operation, source } => {
                assert_eq!(operation, "spawning client-to-target fallback relay");
                assert_eq!(source.kind(), io::ErrorKind::Other);
            }
            other => panic!("expected typed second-spawn error, got {other:?}"),
        }
    }

    #[test]
    fn relay_retries_short_writes_until_the_whole_chunk_is_sent() {
        let mut writer = ShortWriter {
            bytes: Vec::new(),
            maximum_write: 2,
        };
        let cancellation = CancellationToken::new();
        let stopped = AtomicBool::new(false);
        let last_activity = Mutex::new(Instant::now());
        assert_eq!(
            write_relay_all(
                &mut writer,
                b"short-write-safe",
                RelayDirection::ClientToTarget,
                &cancellation,
                &stopped,
                &last_activity,
            )
            .unwrap(),
            None
        );
        assert_eq!(writer.bytes, b"short-write-safe");
    }

    #[test]
    fn relay_retries_an_interrupted_write_without_losing_bytes() {
        let mut writer = InterruptedWriter {
            bytes: Vec::new(),
            interrupted: false,
        };
        let cancellation = CancellationToken::new();
        let stopped = AtomicBool::new(false);
        let last_activity = Mutex::new(Instant::now());

        assert_eq!(
            write_relay_all(
                &mut writer,
                b"interrupted-write-safe",
                RelayDirection::ClientToTarget,
                &cancellation,
                &stopped,
                &last_activity,
            )
            .unwrap(),
            None
        );
        assert_eq!(writer.bytes, b"interrupted-write-safe");
    }

    #[test]
    fn bounded_peer_closed_sockopt_never_masks_zero_or_unbounded_poll() {
        let teardown = io::Error::from(io::ErrorKind::NotConnected);
        assert!(
            ignore_bounded_peer_closed_sockopt(Err(teardown), Duration::from_millis(20)).is_ok()
        );
        let err_zero = ignore_bounded_peer_closed_sockopt(
            Err(io::Error::from(io::ErrorKind::NotConnected)),
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(err_zero.kind(), io::ErrorKind::NotConnected);
        let err_huge = ignore_bounded_peer_closed_sockopt(
            Err(io::Error::from(io::ErrorKind::NotConnected)),
            Duration::MAX,
        )
        .unwrap_err();
        assert_eq!(err_huge.kind(), io::ErrorKind::NotConnected);
        let err_invalid = ignore_bounded_peer_closed_sockopt(
            Err(io::Error::new(io::ErrorKind::InvalidInput, "synthetic")),
            Duration::from_millis(20),
        )
        .unwrap_err();
        assert_eq!(err_invalid.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn relay_client_clean_fin_against_silent_dest_stops_within_drain_timeout() {
        let cancellation = CancellationToken::new();
        let (session, client_peer, mut target_peer) =
            fallback_session(cancellation, &[], Duration::from_millis(20));
        let session = session.with_post_client_eof_drain_timeout(Duration::from_millis(120));
        let started = Instant::now();
        let relay = thread::spawn(move || session.relay());

        // Client sends clean TCP FIN and drops; target stays silent and never closes write half.
        client_peer
            .shutdown(Shutdown::Write)
            .expect("client clean FIN");
        drop(client_peer);

        // Target reads client FIN, keeps its own write half open, then waits for relay teardown.
        target_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set target read timeout");
        let mut buf = [0u8; 16];
        assert_eq!(
            target_peer.read(&mut buf).expect("target observes client FIN"),
            0
        );

        let termination = relay
            .join()
            .expect("relay thread joined")
            .expect("drain timeout terminates cleanly");
        assert_eq!(termination, FallbackRelayTermination::EndOfStream);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "silent dest must be released promptly after drain timeout, elapsed={:?}",
            started.elapsed()
        );
    }

    #[test]
    fn relay_client_clean_fin_against_responsive_dest_delivers_full_response() {
        let cancellation = CancellationToken::new();
        let (session, mut client_peer, mut target_peer) =
            fallback_session(cancellation, &[], Duration::from_millis(20));
        let session = session.with_post_client_eof_drain_timeout(Duration::from_secs(2));
        let relay = thread::spawn(move || session.relay());

        let target_worker = thread::spawn(move || {
            target_peer
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set target read timeout");
            let mut req = Vec::new();
            target_peer.read_to_end(&mut req).expect("read client request and FIN");
            assert_eq!(req, b"half-close-request");
            thread::sleep(Duration::from_millis(80));
            target_peer
                .write_all(b"full-delayed-response")
                .expect("write delayed response");
            target_peer
                .shutdown(Shutdown::Write)
                .expect("target clean FIN");
        });

        client_peer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set client read timeout");
        client_peer
            .write_all(b"half-close-request")
            .expect("write client request");
        client_peer
            .shutdown(Shutdown::Write)
            .expect("client clean FIN");
        let mut resp = Vec::new();
        client_peer
            .read_to_end(&mut resp)
            .expect("read full delayed response");
        assert_eq!(resp, b"full-delayed-response");

        target_worker.join().expect("target worker joined");
        let termination = relay
            .join()
            .expect("relay thread joined")
            .expect("responsive half-close relay succeeds");
        assert_eq!(termination, FallbackRelayTermination::EndOfStream);
    }

    #[test]
    fn relay_bidirectional_silent_fallback_closes_after_idle_timeout() {
        let cancellation = CancellationToken::new();
        let (session, _client_peer, _target_peer) =
            fallback_session(cancellation, &[], Duration::from_millis(20));
        let session = session.with_bidirectional_idle_timeout(Duration::from_millis(120));
        let started = Instant::now();
        let relay = thread::spawn(move || session.relay());

        let termination = relay
            .join()
            .expect("relay thread joined")
            .expect("bidirectional idle timeout terminates cleanly");
        assert_eq!(termination, FallbackRelayTermination::EndOfStream);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "silent fallback must close promptly after idle timeout, elapsed={:?}",
            started.elapsed()
        );
    }

    #[test]
    fn relay_client_clean_fin_streaming_dest_refreshes_post_eof_idle_without_truncation() {
        let cancellation = CancellationToken::new();
        let (session, mut client_peer, mut target_peer) =
            fallback_session(cancellation, &[], Duration::from_millis(20));
        // 400 ms idle timeout; target streams 4 chunks spaced 150 ms apart (~600 ms total > 400 ms),
        // leaving ample margin for CI runner scheduling and OS timer coalescing.
        let session = session.with_post_client_eof_drain_timeout(Duration::from_millis(400));
        let started = Instant::now();
        let relay = thread::spawn(move || session.relay());

        let target_worker = thread::spawn(move || {
            target_peer
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set target read timeout");
            let mut req = Vec::new();
            target_peer
                .read_to_end(&mut req)
                .expect("read client request and FIN");
            assert_eq!(req, b"stream-after-fin");
            for chunk in [b"part-1-", b"part-2-", b"part-3-", b"part-4!"] {
                thread::sleep(Duration::from_millis(150));
                target_peer
                    .write_all(chunk)
                    .expect("write streaming response chunk");
            }
            target_peer
                .shutdown(Shutdown::Write)
                .expect("target clean FIN");
        });

        client_peer
            .set_read_timeout(Some(Duration::from_secs(4)))
            .expect("set client read timeout");
        client_peer
            .write_all(b"stream-after-fin")
            .expect("write client request");
        client_peer
            .shutdown(Shutdown::Write)
            .expect("client clean FIN");
        let mut resp = Vec::new();
        client_peer
            .read_to_end(&mut resp)
            .expect("read full streamed response");
        let relay_result = relay.join().expect("relay thread joined");
        assert_eq!(
            resp,
            b"part-1-part-2-part-3-part-4!",
            "streaming half-close truncated: relay_result={relay_result:?}, elapsed={:?}",
            started.elapsed()
        );
        target_worker.join().expect("target worker joined");
        let termination = relay_result.expect("streaming half-close relay succeeds");
        assert_eq!(termination, FallbackRelayTermination::EndOfStream);
    }
}
