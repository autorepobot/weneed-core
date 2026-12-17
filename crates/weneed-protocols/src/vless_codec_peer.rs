// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Standalone codec peer for the loopback encryption and client lifecycle tests.

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use super::{VlessTcpDispatch, VlessTcpService, is_network_cancellation};
use crate::{EncryptedVlessStream, VisionStream, VlessBodyMode, VlessTransport};
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;
use weneed_reality_server_runtime::{
    AuthenticatedRelayTermination, CancellationAwareAuthenticatedSession,
};
use weneed_vision_core::PaddingEntropy;

/// Terminal outcome of one accepted plain-VLESS TCP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlainVlessTcpServiceTermination {
    /// Both proxied byte-stream directions reached their independent EOF.
    EndOfStream,
    /// The owning Reality server cancelled the connection.
    Cancelled,
    /// A selected Blackhole outbound rejected the request without responding.
    Blocked,
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Authenticates, routes, dials once, responds, and relays one request.
    ///
    /// # Errors
    ///
    /// Returns the first typed VLESS, destination, routing, outbound, or relay
    /// failure. No pre-response failure is retried or acknowledged.
    pub fn handle(
        &self,
        mut session: CancellationAwareAuthenticatedSession,
    ) -> Result<PlainVlessTcpServiceTermination, Box<dyn Error + Send + Sync>> {
        let cancellation = session.cancellation().clone();
        session.set_handshake_cancellation(true);
        let dispatch = match self.dispatch_stream_with_cancellation(
            session,
            Some(&cancellation),
            None,
        ) {
            Ok(dispatch) => dispatch,
            Err(error)
                if is_network_cancellation(&error)
                    || (cancellation.is_cancelled()
                        && CancellationAwareAuthenticatedSession::is_handshake_cancellation(
                            &error,
                        )) =>
            {
                return Ok(PlainVlessTcpServiceTermination::Cancelled);
            }
            Err(error) => return Err(error.into()),
        };
        let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
            return Ok(PlainVlessTcpServiceTermination::Blocked);
        };
        let (accepted, target) = (*accepted, *target);

        let established = match accepted.send_response() {
            Ok(established) => established,
            Err(error)
                if cancellation.is_cancelled()
                    && CancellationAwareAuthenticatedSession::is_handshake_cancellation(&error) =>
            {
                return Ok(PlainVlessTcpServiceTermination::Cancelled);
            }
            Err(error) => return Err(error.into()),
        };
        let body_mode = established.body_mode();
        let vision_padding = weneed_stream_transport::vless::vision_padding_params(established.vision_padding());
        let mut session = established.into_inner();
        session.get_mut().set_handshake_cancellation(false);
        let (_permit, target) = target.into_parts();
        let termination = match (session, body_mode) {
            (VlessTransport::Plain(session), VlessBodyMode::Plain) => session.relay_tcp(target)?,
            (VlessTransport::Plain(mut session), VlessBodyMode::Vision { user_id }) => {
                session.surface_retryable_reads();
                relay_encrypted_tcp(
                    VisionStream::server_with_options(session, user_id, vision_padding, false),
                    target,
                )?
            }
            (VlessTransport::Encrypted(mut session), body_mode) => {
                session.get_mut().surface_retryable_reads();
                match body_mode {
                    VlessBodyMode::Plain => relay_encrypted_tcp(*session, target),
                    VlessBodyMode::Vision { user_id } => relay_encrypted_tcp(
                        VisionStream::server_with_options(*session, user_id, vision_padding, false),
                        target,
                    ),
                }?
            }
        };
        match termination {
            AuthenticatedRelayTermination::EndOfStream => {
                Ok(PlainVlessTcpServiceTermination::EndOfStream)
            }
            AuthenticatedRelayTermination::Cancelled => {
                Ok(PlainVlessTcpServiceTermination::Cancelled)
            }
        }
    }
}

/// Shared cancellation and half-close operations for the two test directions.
pub trait RelayDuplexClient: Read + Write {
    /// Shared lifetime signal, accessible without holding the duplex I/O
    /// mutex after a relay has cloned it for its two directions.
    fn relay_cancellation(&self) -> &CancellationToken;
    /// Returns whether the owning server requested cancellation.
    fn relay_cancelled(&mut self) -> bool;
    /// Half-closes the client write side with the transport's own EOF
    /// semantics (plaintext TCP FIN, Reality TLS `close_notify`). Callers flush
    /// the outermost wrapper first; this method never flushes skipped layers.
    ///
    /// # Errors
    /// Returns any transport I/O error while half-closing the write direction.
    fn relay_close_write(&mut self) -> io::Result<()>;
    /// Existing adapters commit within `write`. A buffered TLS adapter can
    /// finish its accepted ciphertext here, releasing the FIFO gate between
    /// transient socket waits rather than blocking the reverse direction.
    ///
    /// # Errors
    /// Returns any transport I/O error while flushing accepted output.
    fn relay_flush_after_write(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Starts/continues transport write termination. The default preserves
    /// the existing wrappers' flush-then-close order.
    ///
    /// # Errors
    /// Returns any transport I/O error while flushing or closing writes.
    fn relay_finish_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.relay_close_write()
    }
    /// Only adapters with resumable flush/close state opt into retrying after
    /// releasing the client gate. Existing transport behavior is unchanged.
    fn relay_retryable_flush(&self, _error: &io::Error) -> bool {
        false
    }
    /// Returns the cancellation polling interval installed on the session.
    fn relay_poll(&self) -> Duration;
}

impl RelayDuplexClient for CancellationAwareAuthenticatedSession {
    fn relay_cancellation(&self) -> &CancellationToken {
        self.cancellation()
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

impl<S> RelayDuplexClient for EncryptedVlessStream<S>
where
    S: RelayDuplexClient,
{
    fn relay_cancellation(&self) -> &CancellationToken {
        self.get_ref().relay_cancellation()
    }

    fn relay_cancelled(&mut self) -> bool {
        self.get_mut().relay_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.get_mut().relay_close_write()
    }

    fn relay_poll(&self) -> Duration {
        self.get_ref().relay_poll()
    }
}

impl<S, E> RelayDuplexClient for VisionStream<S, E>
where
    S: RelayDuplexClient + weneed_stream_transport::vision_direct::VisionDirectIo,
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    fn relay_cancellation(&self) -> &CancellationToken {
        self.inner_ref().relay_cancellation()
    }

    fn relay_cancelled(&mut self) -> bool {
        self.inner_ref().relay_cancellation().is_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.try_inner_mut()?.relay_close_write()
    }

    fn relay_flush_after_write(&mut self) -> io::Result<()> {
        if self.has_pending_direct_write() {
            self.flush()?;
        }
        self.try_inner_mut()?.relay_flush_after_write()
    }

    fn relay_retryable_flush(&self, error: &io::Error) -> bool {
        self.inner_ref().relay_retryable_flush(error)
            || (self.has_pending_direct_write() && retryable_relay_io(error))
    }

    fn relay_poll(&self) -> Duration {
        self.inner_ref().relay_poll()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EncryptedDirectionEnd {
    EndOfStream,
    Cancelled,
}

#[derive(Debug)]
enum RelayInterruption {
    SiblingStopped,
    Cancelled,
}

impl fmt::Display for RelayInterruption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SiblingStopped => "encrypted VLESS relay sibling stopped",
            Self::Cancelled => "encrypted VLESS relay was cancelled",
        })
    }
}

impl Error for RelayInterruption {}

fn relay_interruption(reason: RelayInterruption) -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, reason)
}

fn record_direction_result(
    result: io::Result<EncryptedDirectionEnd>,
    first_failure: &Mutex<Option<io::Error>>,
) -> EncryptedDirectionEnd {
    match result {
        Ok(end) => end,
        Err(error) => {
            // Only our explicit stop/cancel markers are synthetic. A real
            // provider Interrupted error retains its identity even if an
            // unrelated external cancellation arrives later.
            if !error
                .get_ref()
                .is_some_and(<dyn Error + Send + Sync>::is::<RelayInterruption>)
            {
                let mut first = first_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if first.is_none() {
                    *first = Some(error);
                }
            }
            EncryptedDirectionEnd::Cancelled
        }
    }
}

/// Relays test traffic with one fair turn per read or write attempt.
///
/// # Errors
/// Returns any socket configuration, relay I/O, or worker panic error.
pub fn relay_encrypted_tcp<C>(
    client: C,
    target: TcpStream,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: RelayDuplexClient + Send,
{
    let poll = client.relay_poll();
    let cancellation = client.relay_cancellation().clone();
    // Target writes must return an exact accepted count. A Windows blocking
    // send timeout can otherwise replay an unknown transmitted prefix.
    target.set_read_timeout(None)?;
    target.set_write_timeout(None)?;
    target.set_nonblocking(true)?;
    let target_reader = target.try_clone()?;
    let target_writer = target;
    let uplink_shutdown = target_writer.try_clone()?;
    let downlink_shutdown = target_reader.try_clone()?;
    let target_reader = RelayTargetIo::new(target_reader, poll, Interest::READABLE)?;
    let target_writer = RelayTargetIo::new(target_writer, poll, Interest::WRITABLE)?;
    let client = Arc::new(Mutex::new(client));
    // Windows SRWLOCK allows the
    // polling reader to reacquire a std mutex ahead of a waiting writer. A ticket
    // gate gives both directions access to the client in order of arrival.
    let turn = FairTurn::new();
    let stop = Arc::new(AtomicBool::new(false));
    let first_failure = Mutex::new(None);

    let (uplink, downlink) = thread::scope(|scope| {
        let uplink_client = Arc::clone(&client);
        let uplink_stop = Arc::clone(&stop);
        let uplink_turn = &turn;
        let uplink_cancellation = &cancellation;
        let uplink_failure = &first_failure;
        let uplink = scope.spawn(move || {
            let result = relay_encrypted_uplink(
                &uplink_client,
                target_writer,
                &uplink_stop,
                uplink_turn,
                uplink_cancellation,
            );
            let result = record_direction_result(result, uplink_failure);
            if result != EncryptedDirectionEnd::EndOfStream {
                uplink_stop.store(true, Ordering::SeqCst);
                let _ignored = uplink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        let downlink_client = Arc::clone(&client);
        let downlink_stop = Arc::clone(&stop);
        let downlink_turn = &turn;
        let downlink_cancellation = &cancellation;
        let downlink_failure = &first_failure;
        let downlink = scope.spawn(move || {
            let result = relay_encrypted_downlink(
                &downlink_client,
                target_reader,
                &downlink_stop,
                downlink_turn,
                downlink_cancellation,
            );
            let result = record_direction_result(result, downlink_failure);
            if result != EncryptedDirectionEnd::EndOfStream {
                downlink_stop.store(true, Ordering::SeqCst);
                let _ignored = downlink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        (uplink.join(), downlink.join())
    });

    if let Some(error) = first_failure
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(error);
    }
    let uplink = uplink.map_err(|_| io::Error::other("encrypted VLESS relay worker panicked"))?;
    let downlink =
        downlink.map_err(|_| io::Error::other("encrypted VLESS relay worker panicked"))?;
    match (uplink, downlink) {
        (EncryptedDirectionEnd::Cancelled, _) | (_, EncryptedDirectionEnd::Cancelled) => {
            Ok(AuthenticatedRelayTermination::Cancelled)
        }
        (EncryptedDirectionEnd::EndOfStream, EncryptedDirectionEnd::EndOfStream) => {
            Ok(AuthenticatedRelayTermination::EndOfStream)
        }
    }
}

fn relay_encrypted_uplink<C>(
    client: &Arc<Mutex<C>>,
    mut target: RelayTargetIo,
    stop: &AtomicBool,
    turn: &FairTurn,
    cancellation: &CancellationToken,
) -> io::Result<EncryptedDirectionEnd>
where
    C: RelayDuplexClient,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) || cancellation.is_cancelled() {
            return Ok(EncryptedDirectionEnd::Cancelled);
        }
        let (result, cancelled) = {
            let mut client = lock_encrypted_client(client, turn)?;
            let result = client.read(&mut buffer);
            let cancelled = client.relay_cancelled();
            (result, cancelled)
        };
        match result {
            Ok(0) => {
                target.shutdown(Shutdown::Write)?;
                return Ok(EncryptedDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "read count exceeded relay buffer",
                    )
                })?;
                write_target_retry(&mut target, chunk, stop, cancellation)?;
            }
            Err(_) if cancelled => return Ok(EncryptedDirectionEnd::Cancelled),
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(EncryptedDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn relay_encrypted_downlink<C>(
    client: &Arc<Mutex<C>>,
    mut target: RelayTargetIo,
    stop: &AtomicBool,
    turn: &FairTurn,
    cancellation: &CancellationToken,
) -> io::Result<EncryptedDirectionEnd>
where
    C: RelayDuplexClient,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) || cancellation.is_cancelled() {
            return Ok(EncryptedDirectionEnd::Cancelled);
        }
        match target.read(&mut buffer) {
            Ok(0) => {
                close_encrypted_client_write(client, turn)?;
                return Ok(EncryptedDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "read count exceeded relay buffer",
                    )
                })?;
                write_encrypted_client_retry(client, chunk, stop, turn)?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(EncryptedDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn write_target_retry<W: Write>(
    target: &mut W,
    bytes: &[u8],
    stop: &AtomicBool,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        if cancellation.is_cancelled() {
            return Err(relay_interruption(RelayInterruption::Cancelled));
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

/// One direction's original target socket. Its readiness owner is
/// confined to its existing worker; no helper or TLS state is duplicated.
struct RelayTargetIo {
    socket: MioTcpStream,
    readiness: Poll,
    events: Events,
    interval: Duration,
    interest: Interest,
}

impl Read for RelayTargetIo {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let result = self.socket.read(bytes);
        self.after_io(result)
    }
}

impl Write for RelayTargetIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.socket.write(bytes);
        self.after_io(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush().map_err(counted_target_error)
    }
}

impl RelayTargetIo {
    fn new(socket: TcpStream, interval: Duration, interest: Interest) -> io::Result<Self> {
        let mut socket = MioTcpStream::from_std(socket);
        let readiness = Poll::new()?;
        readiness
            .registry()
            .register(&mut socket, Token(0), interest)?;
        Ok(Self {
            socket,
            readiness,
            events: Events::with_capacity(4),
            interval,
            interest,
        })
    }

    fn shutdown(&self, direction: Shutdown) -> io::Result<()> {
        self.socket.shutdown(direction)
    }

    fn after_io(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                // Only a zero-count nonblocking wait is retryable. Wait for
                // this direction alone so a silent reader cannot spin on the
                // other direction's writability on Windows.
                self.readiness
                    .registry()
                    .reregister(&mut self.socket, Token(0), self.interest)
                    .map_err(counted_target_error)?;
                self.events.clear();
                match self.readiness.poll(&mut self.events, Some(self.interval)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(counted_target_error(error)),
                }
                Err(error)
            }
            Err(error) => Err(counted_target_error(error)),
            result => result,
        }
    }
}

impl Drop for RelayTargetIo {
    fn drop(&mut self) {
        let _deregister = self.readiness.registry().deregister(&mut self.socket);
    }
}

fn counted_target_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::TimedOut {
        // A nonblocking timeout is terminal, not the legacy blocking relay's
        // SO_SNDTIMEO polling signal. Keep the actual OS error as the source.
        io::Error::other(error)
    } else {
        error
    }
}

fn write_encrypted_client_retry<C>(
    client: &Arc<Mutex<C>>,
    bytes: &[u8],
    stop: &AtomicBool,
    turn: &FairTurn,
) -> io::Result<()>
where
    C: RelayDuplexClient,
{
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        let (result, cancelled) = {
            let mut client = lock_encrypted_client(client, turn)?;
            let result = client.write(remaining);
            let cancelled = client.relay_cancelled();
            (result, cancelled)
        };
        match result {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                remaining = remaining.get(written..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
                })?;
            }
            Err(_) if cancelled => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => return Err(error),
        }
    }
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        let mut client = lock_encrypted_client(client, turn)?;
        match client.relay_flush_after_write() {
            Ok(()) => return Ok(()),
            Err(_) if client.relay_cancelled() => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if client.relay_retryable_flush(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

fn close_encrypted_client_write<C>(client: &Arc<Mutex<C>>, turn: &FairTurn) -> io::Result<()>
where
    C: RelayDuplexClient,
{
    loop {
        let mut client = lock_encrypted_client(client, turn)?;
        match client.relay_finish_write() {
            Ok(()) => return Ok(()),
            Err(_) if client.relay_cancelled() => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if client.relay_retryable_flush(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

/// FIFO ticket gate ordering the two relay directions' client acquisitions.
/// std `Mutex` on Windows (SRWLOCK) permits barging: a hot polling loop that
/// re-locks immediately after releasing can starve a queued waiter for seconds
/// when relaying encrypted Vision traffic. The gate grants turns in arrival order, so a waiter
/// queued while the other direction polls is served within one poll cycle.
/// With no waiter, behavior matches a plain mutex; the gate's own inner mutex
/// is held only for counter updates, never across I/O.
struct FairTurn {
    state: Mutex<FairTurnState>,
    released: Condvar,
}

struct FairTurnState {
    next_ticket: u64,
    serving: u64,
}

struct FairTurnGuard<'a> {
    turn: &'a FairTurn,
}

impl FairTurn {
    fn new() -> Self {
        Self {
            state: Mutex::new(FairTurnState {
                next_ticket: 0,
                serving: 0,
            }),
            released: Condvar::new(),
        }
    }

    fn wait_turn(&self) -> FairTurnGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        while state.serving != ticket {
            state = self
                .released
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        FairTurnGuard { turn: self }
    }
}

impl Drop for FairTurnGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .turn
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.serving = state.serving.wrapping_add(1);
        drop(state);
        self.turn.released.notify_all();
    }
}

/// One FIFO-ordered hold of the shared duplex relay client.
struct RelayClientPermit<'a, C> {
    // Held for the whole critical section; advancing the turn before the inner
    // mutex release only lets the next ticket block on that mutex briefly.
    _turn: FairTurnGuard<'a>,
    client: std::sync::MutexGuard<'a, C>,
}

impl<C> std::ops::Deref for RelayClientPermit<'_, C> {
    type Target = C;
    fn deref(&self) -> &C {
        &self.client
    }
}

impl<C> std::ops::DerefMut for RelayClientPermit<'_, C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.client
    }
}

fn lock_encrypted_client<'a, C>(
    client: &'a Arc<Mutex<C>>,
    turn: &'a FairTurn,
) -> io::Result<RelayClientPermit<'a, C>> {
    let turn_guard = turn.wait_turn();
    let client = client
        .lock()
        .map_err(|_| io::Error::other("encrypted VLESS relay state is poisoned"))?;
    Ok(RelayClientPermit {
        _turn: turn_guard,
        client,
    })
}

#[must_use]
fn retryable_relay_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
#[path = "unit_tests/inline/plain_vless_tcp_tests.rs"]
mod tests;
