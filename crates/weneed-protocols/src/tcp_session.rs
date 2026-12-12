// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Established outbound TCP session handles and pure dispatch timing/socket helpers.
//!
//! Shared between `weneed-protocols` (SOCKS/server relays and resolution helpers) and
//! `weneed-runtime::tcp_dispatcher` (`TcpDispatcher`).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::SocksReplyCode;

use crate::connection_budget::{ConnectionPermit, StreamPermit};
use crate::policy_types::GroupCancellation;
use crate::stats_hooks::{ActiveConnectionCounters, ActiveConnectionGuard};
use crate::{PathLease, TcpDispatchError};

/// Independent read direction of one established outbound TCP session.
pub struct EstablishedTcpReadHalf {
    inner: TcpStream,
    _socket: Option<Arc<ConnectionPermit>>,
    stream_permit: Option<Arc<StreamPermit>>,
    active_stats: Option<Arc<ActiveConnectionGuard>>,
    group_cancel: Option<GroupCancellation>,
    kick_cancel: Option<CancellationToken>,
}

impl Drop for EstablishedTcpReadHalf {
    fn drop(&mut self) {
        drop(self.stream_permit.take());
    }
}

impl EstablishedTcpReadHalf {
    /// Configures the blocking read poll interval for Freedom TCP sockets.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if setting the socket read timeout fails.
    pub fn set_poll_interval(&self, interval: Duration) -> io::Result<()> {
        self.inner.set_read_timeout(Some(interval))
    }

    fn is_cancelled(&self) -> bool {
        self.group_cancel
            .as_ref()
            .is_some_and(GroupCancellation::is_cancelled)
            || self
                .kick_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }
}

impl Read for EstablishedTcpReadHalf {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection cancelled",
            ));
        }
        let res = self.inner.read(output);
        if self.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection cancelled",
            ));
        }
        res
    }
}

/// Independent write direction of one established outbound TCP session.
pub struct EstablishedTcpWriteHalf {
    inner: TcpStream,
    _socket: Option<Arc<ConnectionPermit>>,
    stream_permit: Option<Arc<StreamPermit>>,
    active_stats: Option<Arc<ActiveConnectionGuard>>,
    group_cancel: Option<GroupCancellation>,
    kick_cancel: Option<CancellationToken>,
}

impl Drop for EstablishedTcpWriteHalf {
    fn drop(&mut self) {
        drop(self.stream_permit.take());
        drop(self.active_stats.take());
    }
}

impl EstablishedTcpWriteHalf {
    /// Configures the blocking write poll interval for Freedom TCP sockets.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if setting the socket write timeout fails.
    pub fn set_poll_interval(&self, interval: Duration) -> io::Result<()> {
        self.inner.set_write_timeout(Some(interval))
    }

    /// Half-closes the outbound write direction.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if shutting down or closing the outbound write half fails.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.inner.shutdown(Shutdown::Write)
    }
}

impl Write for EstablishedTcpWriteHalf {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self
            .group_cancel
            .as_ref()
            .is_some_and(GroupCancellation::is_cancelled)
            || self
                .kick_cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection cancelled",
            ));
        }
        self.inner.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Whole-session abort authority used only for cancellation or hard failure.
pub struct EstablishedTcpAbortHandle {
    inner: TcpStream,
    _network_lease: Option<PathLease>,
    _socket: Option<Arc<ConnectionPermit>>,
    stream_permit: Option<Arc<StreamPermit>>,
}

impl Drop for EstablishedTcpAbortHandle {
    fn drop(&mut self) {
        drop(self.stream_permit.take());
    }
}

impl EstablishedTcpAbortHandle {
    pub fn abort(&self) {
        let _ = self.inner.shutdown(Shutdown::Both);
    }
}

struct EstablishedTcpSessionInner {
    reader: EstablishedTcpReadHalf,
    writer: EstablishedTcpWriteHalf,
    abort: EstablishedTcpAbortHandle,
    initial_payload: Vec<u8>,
}

/// Established duplex session plus the exactly-once pipelined client prefix.
pub struct EstablishedTcpSession {
    inner: Box<EstablishedTcpSessionInner>,
    pub selected_outbound: Option<usize>,
}

impl EstablishedTcpSession {
    /// Wraps a connected Freedom TCP socket into split read/write/abort handles with lease cleanup.
    ///
    /// # Errors
    ///
    /// Returns [`TcpDispatchError::SessionPreparation`] if cloning the OS TCP socket fails.
    pub fn freedom(
        stream: TcpStream,
        initial_payload: Vec<u8>,
        network_lease: PathLease,
        reservation: Option<ConnectionPermit>,
    ) -> Result<Self, TcpDispatchError> {
        let reservation = reservation.map(Arc::new);
        let writer = stream
            .try_clone()
            .map_err(|error| TcpDispatchError::SessionPreparation { kind: error.kind() })?;
        let abort = stream
            .try_clone()
            .map_err(|error| TcpDispatchError::SessionPreparation { kind: error.kind() })?;
        let network_abort = stream
            .try_clone()
            .map_err(|error| TcpDispatchError::SessionPreparation { kind: error.kind() })?;
        let network_abort = (network_abort, reservation.clone());
        network_lease.register_abort(move || {
            let _ignored = network_abort.0.shutdown(Shutdown::Both);
            drop(network_abort);
        });
        Ok(Self {
            inner: Box::new(EstablishedTcpSessionInner {
                reader: EstablishedTcpReadHalf {
                    inner: stream,
                    _socket: reservation.clone(),
                    stream_permit: None,
                    active_stats: None,
                    group_cancel: None,
                    kick_cancel: None,
                },
                writer: EstablishedTcpWriteHalf {
                    inner: writer,
                    _socket: reservation.clone(),
                    stream_permit: None,
                    active_stats: None,
                    group_cancel: None,
                    kick_cancel: None,
                },
                abort: EstablishedTcpAbortHandle {
                    inner: abort,
                    _network_lease: Some(network_lease),
                    _socket: reservation,
                    stream_permit: None,
                },
                initial_payload,
            }),
            selected_outbound: None,
        })
    }

    #[must_use]
    pub fn with_stream_permit(mut self, permit: Option<StreamPermit>) -> Self {
        let shared = permit.map(Arc::new);
        self.inner.reader.stream_permit.clone_from(&shared);
        self.inner.writer.stream_permit.clone_from(&shared);
        self.inner.abort.stream_permit = shared;
        self
    }

    #[must_use]
    pub const fn with_selected_outbound(mut self, outbound_index: usize) -> Self {
        self.selected_outbound = Some(outbound_index);
        self
    }

    #[must_use]
    pub fn with_group_cancel(mut self, group_cancel: Option<GroupCancellation>) -> Self {
        self.inner.reader.group_cancel.clone_from(&group_cancel);
        self.inner.writer.group_cancel = group_cancel;
        self
    }

    #[must_use]
    pub fn with_active_stats(
        mut self,
        guard: Option<ActiveConnectionGuard>,
        kick_cancel: Option<CancellationToken>,
    ) -> Self {
        let shared = guard.map(Arc::new);
        self.inner.reader.active_stats.clone_from(&shared);
        self.inner.writer.active_stats = shared;
        self.inner.reader.kick_cancel.clone_from(&kick_cancel);
        self.inner.writer.kick_cancel = kick_cancel;
        self
    }

    #[must_use]
    pub fn live_counters(&self) -> Option<ActiveConnectionCounters> {
        self.inner
            .reader
            .active_stats
            .as_deref()
            .map(ActiveConnectionGuard::live_counters)
    }

    /// Return bytes read after the SOCKS CONNECT frame.
    #[must_use]
    pub fn initial_payload(&self) -> &[u8] {
        &self.inner.initial_payload
    }

    /// Transfer independent directions, abort authority, and application
    /// prefix into the scoped relay owner.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        EstablishedTcpReadHalf,
        EstablishedTcpWriteHalf,
        EstablishedTcpAbortHandle,
        Vec<u8>,
    ) {
        let inner = *self.inner;
        (
            inner.reader,
            inner.writer,
            inner.abort,
            inner.initial_payload,
        )
    }

    /// The direct TCP socket has connected.
    #[must_use]
    pub const fn socks_reply(&self) -> SocksReplyCode {
        SocksReplyCode::Succeeded
    }
}

impl fmt::Debug for EstablishedTcpSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EstablishedTcpSession")
            .field("initial_payload_bytes", &self.inner.initial_payload.len())
            .finish_non_exhaustive()
    }
}

/// Terminal result of route and outbound establishment.
pub enum TcpDispatchOutcome {
    /// Blackhole rejected without DNS or target socket work.
    Blocked,
    /// Freedom reached its connected-socket commit point.
    Established(EstablishedTcpSession),
}

impl TcpDispatchOutcome {
    /// Return the exact SOCKS reply authorized by this outcome.
    #[must_use]
    pub const fn socks_reply(&self) -> SocksReplyCode {
        match self {
            Self::Blocked => SocksReplyCode::ConnectionNotAllowed,
            Self::Established(_) => SocksReplyCode::Succeeded,
        }
    }
}

impl fmt::Debug for TcpDispatchOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => formatter.write_str("TcpDispatchOutcome::Blocked"),
            Self::Established(session) => formatter
                .debug_tuple("TcpDispatchOutcome::Established")
                .field(session)
                .finish(),
        }
    }
}

#[must_use]
pub fn canonical_socket(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

#[must_use]
pub fn address_attempt_deadline(deadline: Instant, remaining: usize) -> Instant {
    if remaining <= 1 {
        return deadline;
    }
    let now = Instant::now();
    let slots = u32::try_from(remaining).unwrap_or(u32::MAX);
    now + deadline.saturating_duration_since(now) / slots
}

/// Checks whether a dispatch operation has been cancelled or reached its deadline.
///
/// # Errors
///
/// Returns [`TcpDispatchError::Cancelled`] or [`TcpDispatchError::DeadlineExceeded`].
pub fn check_dispatch_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), TcpDispatchError> {
    if cancellation.is_cancelled() {
        Err(TcpDispatchError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(TcpDispatchError::DeadlineExceeded)
    } else {
        Ok(())
    }
}
