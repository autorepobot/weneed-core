// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::net::TcpListener as MioTcpListener;
use mio::{Events, Interest, Poll, Token};
use weneed_reality_server_flight::CancellationToken;

use crate::{AcceptedConnection, RealityServerRuntime, RuntimeError};

const LISTENER_TOKEN: Token = Token(0);

/// Failure while binding or waiting on the long-lived Reality listener.
#[derive(Debug)]
pub enum RealityListenerError {
    InvalidPollInterval,
    Cancelled,
    Io {
        operation: &'static str,
        source: io::Error,
    },
}

impl RealityListenerError {
    fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }
}

impl fmt::Display for RealityListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPollInterval => {
                formatter.write_str("Reality listener poll interval must be non-zero")
            }
            Self::Cancelled => formatter.write_str("Reality listener was cancelled"),
            Self::Io { operation, source } => write!(formatter, "{operation}: {source}"),
        }
    }
}

impl Error for RealityListenerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidPollInterval | Self::Cancelled => None,
        }
    }
}

/// Cancellable TCP listener that does not serialize Reality handshakes.
pub struct RealityServerListener {
    listener: MioTcpListener,
    poll: Poll,
    events: Events,
    runtime: Arc<RealityServerRuntime>,
    cancellation_poll: Duration,
    peer_filter: Option<Box<dyn Fn(IpAddr) -> bool + Send + Sync>>,
}

impl fmt::Debug for RealityServerListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityServerListener")
            .field("local_addr", &self.listener.local_addr())
            .field("cancellation_poll", &self.cancellation_poll)
            .finish_non_exhaustive()
    }
}

impl RealityServerListener {
    /// Binds one nonblocking listener around a reusable server runtime.
    ///
    /// # Errors
    ///
    /// Returns a typed policy or socket error. No background task is started.
    pub fn bind(
        listen_address: SocketAddr,
        runtime: Arc<RealityServerRuntime>,
        cancellation_poll: Duration,
    ) -> Result<Self, RealityListenerError> {
        if cancellation_poll.is_zero() {
            return Err(RealityListenerError::InvalidPollInterval);
        }
        let mut listener = MioTcpListener::bind(listen_address)
            .map_err(|error| RealityListenerError::io("binding Reality listener", error))?;
        let poll = Poll::new()
            .map_err(|error| RealityListenerError::io("creating listener poller", error))?;
        poll.registry()
            .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)
            .map_err(|error| RealityListenerError::io("registering Reality listener", error))?;
        Ok(Self {
            listener,
            poll,
            events: Events::with_capacity(16),
            runtime,
            cancellation_poll,
            peer_filter: None,
        })
    }

    /// Installs a physical peer check before any REALITY connection is created.
    #[must_use]
    pub fn with_peer_filter(
        mut self,
        filter: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.peer_filter = Some(Box::new(filter));
        self
    }

    /// Returns the bound local address.
    ///
    /// # Errors
    ///
    /// Returns the platform socket error when the address cannot be queried.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts one socket without performing its potentially slow handshake.
    ///
    /// The returned pending connection retains the actual accept instant, so
    /// dispatching it to another worker cannot refresh the connection budget.
    /// This method always attempts `accept` before polling, which remains safe
    /// with edge-triggered pollers even when a previous call left backlog.
    ///
    /// # Errors
    ///
    /// Returns cancellation or listener/socket setup failures.
    pub fn accept(
        &mut self,
        cancellation: CancellationToken,
    ) -> Result<PendingRealityConnection, RealityListenerError> {
        loop {
            if cancellation.is_cancelled() {
                return Err(RealityListenerError::Cancelled);
            }
            match self.listener.accept() {
                Ok((stream, peer_addr)) => {
                    let accepted_at = Instant::now();
                    if cancellation.is_cancelled() {
                        return Err(RealityListenerError::Cancelled);
                    }
                    if self
                        .peer_filter
                        .as_ref()
                        .is_some_and(|filter| !filter(peer_addr.ip()))
                    {
                        continue;
                    }
                    let stream = TcpStream::from(stream);
                    stream.set_nonblocking(false).map_err(|error| {
                        RealityListenerError::io("making accepted Reality socket blocking", error)
                    })?;
                    stream
                        .set_nodelay(true)
                        .map_err(|error| RealityListenerError::io("enabling TCP_NODELAY", error))?;
                    return Ok(PendingRealityConnection {
                        stream,
                        peer_addr,
                        accepted_at,
                        runtime: Arc::clone(&self.runtime),
                        cancellation,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(RealityListenerError::io(
                        "accepting Reality connection",
                        error,
                    ));
                }
            }

            self.events.clear();
            match self
                .poll
                .poll(&mut self.events, Some(self.cancellation_poll))
            {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(RealityListenerError::io(
                        "waiting for Reality connection",
                        error,
                    ));
                }
            }
        }
    }
}

/// An accepted socket ready to be dispatched to a handshake worker.
pub struct PendingRealityConnection {
    stream: TcpStream,
    peer_addr: SocketAddr,
    accepted_at: Instant,
    runtime: Arc<RealityServerRuntime>,
    cancellation: CancellationToken,
}

impl fmt::Debug for PendingRealityConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingRealityConnection")
            .field("local_addr", &self.stream.local_addr())
            .field("peer_addr", &self.peer_addr)
            .field("accepted_at", &self.accepted_at)
            .finish_non_exhaustive()
    }
}

impl PendingRealityConnection {
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// Runs the bounded Stage D handshake from the original accept instant.
    ///
    /// # Errors
    ///
    /// Returns the same typed failures as [`RealityServerRuntime::accept`].
    pub fn handshake(self) -> Result<AcceptedConnection, RuntimeError> {
        self.runtime
            .accept_started_at(self.stream, self.cancellation, self.accepted_at)
    }
}
