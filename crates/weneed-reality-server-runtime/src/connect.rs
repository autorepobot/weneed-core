// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token};
use weneed_reality_server_flight::CancellationToken;

use crate::{DeadlineError, PhaseBudget, RuntimeError};

const TARGET_CONNECT_TOKEN: Token = Token(0);

/// Injected physical connector for an already resolved Reality observation target.
///
/// The owner supplies the same connection-phase deadline and cancellation token
/// used by the handshake. Implementations must protect/bind before connecting,
/// honor this non-refreshing budget, and return the sole connected socket.
pub trait RealityTargetConnector: Send + Sync {
    /// Reserves a physical socket before the dial. The optional reservation
    /// lives through observation and any fallback on that socket.
    ///
    /// # Errors
    /// Returns the connector's resource admission error.
    fn reserve_target_socket(&self) -> io::Result<Option<Box<dyn Send + Sync>>> {
        Ok(None)
    }

    /// Connect one target exactly once within the supplied lifetime.
    ///
    /// # Errors
    /// Returns the connector's policy, cancellation, deadline or socket error.
    /// An actual cancellation may carry [`DeadlineError::Cancelled`] as its
    /// `io::Error` source; an arbitrary I/O error is never reclassified from a
    /// cancellation token that was set after that operation failed.
    fn connect(
        &self,
        address: SocketAddr,
        deadline: Instant,
        poll: Duration,
        cancellation: &CancellationToken,
    ) -> io::Result<TcpStream>;
}

pub(crate) fn connect_target_with(
    connector: &dyn RealityTargetConnector,
    address: SocketAddr,
    phase: &PhaseBudget,
) -> Result<TcpStream, RuntimeError> {
    phase.remaining_at(Instant::now())?;
    let stream = connector
        .connect(
            address,
            phase.deadline(),
            phase.cancellation_poll(),
            phase.cancellation(),
        )
        .map_err(|error| {
            if let Some(cancelled @ DeadlineError::Cancelled { .. }) = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<DeadlineError>())
            {
                RuntimeError::Deadline(*cancelled)
            } else {
                RuntimeError::io("connecting protected observation target", error)
            }
        })?;
    // Discard even a connected socket if its publication budget expired.
    phase.remaining_at(Instant::now())?;
    Ok(stream)
}

pub(crate) fn connect_target(
    address: SocketAddr,
    phase: &PhaseBudget,
) -> Result<TcpStream, RuntimeError> {
    phase.remaining_at(Instant::now())?;
    let attempt = MioConnectAttempt::start(address)
        .map_err(|error| RuntimeError::io("starting target connection", error))?;
    await_target_connect(attempt, phase)
}

trait PendingConnect {
    type Connected;

    fn wait_for_event(&mut self, timeout: Duration) -> io::Result<bool>;
    fn take_error(&mut self) -> io::Result<Option<io::Error>>;
    fn peer_addr(&mut self) -> io::Result<SocketAddr>;
    fn finish(self) -> io::Result<Self::Connected>;
}

fn await_target_connect<A: PendingConnect>(
    mut attempt: A,
    phase: &PhaseBudget,
) -> Result<A::Connected, RuntimeError> {
    loop {
        let timeout = phase.io_slice_at(Instant::now())?;
        let event = match attempt.wait_for_event(timeout) {
            Ok(event) => event,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                phase.remaining_at(Instant::now())?;
                continue;
            }
            Err(error) => {
                return Err(RuntimeError::io("waiting for target connection", error));
            }
        };
        phase.remaining_at(Instant::now())?;
        // A failure can complete between the OS connect call and poll
        // registration. Probe SO_ERROR after every bounded wait, but never
        // accept peer_addr() as proof of success until Mio reports readiness.
        // Windows can return the requested peer address for an unconnected
        // socket.
        if let Some(error) = attempt
            .take_error()
            .map_err(|error| RuntimeError::io("reading target connection error", error))?
        {
            return Err(RuntimeError::io("connecting to target", error));
        }
        if !event {
            continue;
        }
        match attempt.peer_addr() {
            Ok(_) => {
                phase.remaining_at(Instant::now())?;
                return attempt
                    .finish()
                    .map_err(|error| RuntimeError::io("finalizing target connection", error));
            }
            Err(error) if is_connect_pending(&error) => {}
            Err(error) => {
                return Err(RuntimeError::io(
                    "checking target connection completion",
                    error,
                ));
            }
        }
    }
}

fn is_connect_pending(error: &io::Error) -> bool {
    let pending_kind = matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    );
    #[cfg(unix)]
    {
        pending_kind
            || matches!(
                error.raw_os_error(),
                Some(libc::EINPROGRESS | libc::EALREADY)
            )
    }
    #[cfg(not(unix))]
    {
        pending_kind
    }
}

struct MioConnectAttempt {
    poll: Poll,
    events: Events,
    stream: MioTcpStream,
}

impl MioConnectAttempt {
    fn start(address: SocketAddr) -> io::Result<Self> {
        let mut stream = MioTcpStream::connect(address)?;
        let poll = Poll::new()?;
        poll.registry()
            .register(&mut stream, TARGET_CONNECT_TOKEN, Interest::WRITABLE)?;
        Ok(Self {
            poll,
            events: Events::with_capacity(4),
            stream,
        })
    }
}

impl PendingConnect for MioConnectAttempt {
    type Connected = TcpStream;

    fn wait_for_event(&mut self, timeout: Duration) -> io::Result<bool> {
        self.events.clear();
        self.poll.poll(&mut self.events, Some(timeout))?;
        Ok(self
            .events
            .iter()
            .any(|event| event.token() == TARGET_CONNECT_TOKEN))
    }

    fn take_error(&mut self) -> io::Result<Option<io::Error>> {
        self.stream.take_error()
    }

    fn peer_addr(&mut self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    fn finish(mut self) -> io::Result<Self::Connected> {
        self.poll.registry().deregister(&mut self.stream)?;
        let stream = TcpStream::from(self.stream);
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use weneed_reality_server_flight::CancellationToken;

    use crate::{ConnectionLifetime, DeadlineError, FlightDeadlinePolicy, FlightPhase};

    use super::*;

    struct FakeAttempt {
        waits: Arc<AtomicUsize>,
        events: VecDeque<io::Result<bool>>,
        socket_errors: VecDeque<io::Result<Option<io::Error>>>,
        peers: VecDeque<io::Result<SocketAddr>>,
        cancel_after_wait: Option<CancellationToken>,
    }

    impl PendingConnect for FakeAttempt {
        type Connected = &'static str;

        fn wait_for_event(&mut self, _timeout: Duration) -> io::Result<bool> {
            self.waits.fetch_add(1, Ordering::Relaxed);
            if let Some(cancellation) = self.cancel_after_wait.take() {
                cancellation.cancel();
            }
            self.events.pop_front().unwrap_or(Ok(false))
        }

        fn take_error(&mut self) -> io::Result<Option<io::Error>> {
            self.socket_errors.pop_front().unwrap_or(Ok(None))
        }

        fn peer_addr(&mut self) -> io::Result<SocketAddr> {
            self.peers.pop_front().unwrap_or_else(|| {
                Err(io::Error::new(io::ErrorKind::NotConnected, "still pending"))
            })
        }

        fn finish(self) -> io::Result<Self::Connected> {
            Ok("connected")
        }
    }

    fn dial_phase(cancellation: CancellationToken) -> PhaseBudget {
        let policy = FlightDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .unwrap();
        ConnectionLifetime::new_at(Instant::now(), policy, cancellation)
            .unwrap()
            .phase_at(FlightPhase::TargetDial, Instant::now())
            .unwrap()
    }

    struct RejectConnector {
        calls: AtomicUsize,
        deadline: Instant,
        cancel_on_call: bool,
        error_kind: io::ErrorKind,
    }

    impl RealityTargetConnector for RejectConnector {
        fn connect(
            &self,
            address: SocketAddr,
            deadline: Instant,
            poll: Duration,
            cancellation: &CancellationToken,
        ) -> io::Result<TcpStream> {
            assert_eq!(address, "127.0.0.1:9".parse().unwrap());
            assert_eq!(deadline, self.deadline);
            assert_eq!(poll, Duration::from_millis(10));
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.cancel_on_call {
                cancellation.cancel();
            }
            Err(self.error_kind.into())
        }
    }

    #[test]
    fn injected_connector_receives_the_original_phase_budget() {
        let phase = dial_phase(CancellationToken::new());
        let connector = RejectConnector {
            calls: AtomicUsize::new(0),
            deadline: phase.deadline(),
            cancel_on_call: false,
            error_kind: io::ErrorKind::PermissionDenied,
        };
        let error =
            connect_target_with(&connector, "127.0.0.1:9".parse().unwrap(), &phase).unwrap_err();
        assert!(
            matches!(error, RuntimeError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied)
        );
        assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn injected_connector_failure_is_not_masked_by_later_cancellation() {
        for error_kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::Interrupted,
        ] {
            let cancellation = CancellationToken::new();
            let phase = dial_phase(cancellation.clone());
            let connector = RejectConnector {
                calls: AtomicUsize::new(0),
                deadline: phase.deadline(),
                cancel_on_call: true,
                error_kind,
            };
            let address = "127.0.0.1:9".parse().unwrap();
            let error = connect_target_with(&connector, address, &phase).unwrap_err();
            assert!(matches!(error, RuntimeError::Io { source, .. }
            if source.kind() == error_kind));
            assert!(cancellation.is_cancelled());
            assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
            assert!(matches!(
                connect_target_with(&connector, address, &phase),
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
            ));
            assert_eq!(connector.calls.load(Ordering::SeqCst), 1);
        }
    }

    struct CancelledConnector;
    impl RealityTargetConnector for CancelledConnector {
        fn connect(
            &self,
            _: SocketAddr,
            _: Instant,
            _: Duration,
            _: &CancellationToken,
        ) -> io::Result<TcpStream> {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                DeadlineError::Cancelled {
                    phase: FlightPhase::TargetDial,
                },
            ))
        }
    }

    #[test]
    fn injected_connector_preserves_an_actual_typed_cancellation() {
        let phase = dial_phase(CancellationToken::new());
        assert!(matches!(
            connect_target_with(&CancelledConnector, "127.0.0.1:9".parse().unwrap(), &phase),
            Err(RuntimeError::Deadline(DeadlineError::Cancelled {
                phase: FlightPhase::TargetDial
            }))
        ));
    }

    struct ConnectedThenCancelled {
        stream: std::sync::Mutex<Option<TcpStream>>,
    }
    impl RealityTargetConnector for ConnectedThenCancelled {
        fn connect(
            &self,
            _: SocketAddr,
            _: Instant,
            _: Duration,
            cancellation: &CancellationToken,
        ) -> io::Result<TcpStream> {
            let stream = self.stream.lock().unwrap().take().unwrap();
            cancellation.cancel();
            Ok(stream)
        }
    }

    #[test]
    fn injected_connected_socket_is_dropped_when_cancelled_before_publication() {
        use std::io::Read as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let connector = ConnectedThenCancelled {
            stream: std::sync::Mutex::new(Some(stream)),
        };
        let phase = dial_phase(CancellationToken::new());
        assert!(matches!(
            connect_target_with(&connector, address, &phase),
            Err(RuntimeError::Deadline(DeadlineError::Cancelled {
                phase: FlightPhase::TargetDial
            }))
        ));
        assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
    }

    #[test]
    fn cancellation_drops_one_pending_attempt_without_redialing() {
        let cancellation = CancellationToken::new();
        let waits = Arc::new(AtomicUsize::new(0));
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(false)]),
            socket_errors: VecDeque::new(),
            peers: VecDeque::new(),
            cancel_after_wait: Some(cancellation.clone()),
        };

        let error = await_target_connect(attempt, &dial_phase(cancellation)).unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Deadline(DeadlineError::Cancelled {
                phase: FlightPhase::TargetDial
            })
        ));
        assert_eq!(waits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn readiness_requires_no_socket_error_and_a_connected_peer() {
        let waits = Arc::new(AtomicUsize::new(0));
        let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(true)]),
            socket_errors: VecDeque::from([Ok(None)]),
            peers: VecDeque::from([Ok(address)]),
            cancel_after_wait: None,
        };

        let connected =
            await_target_connect(attempt, &dial_phase(CancellationToken::new())).unwrap();
        assert_eq!(connected, "connected");
        assert_eq!(waits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn socket_error_wins_over_writable_readiness() {
        let attempt = FakeAttempt {
            waits: Arc::new(AtomicUsize::new(0)),
            events: VecDeque::from([Ok(true)]),
            socket_errors: VecDeque::from([Ok(Some(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "refused",
            )))]),
            peers: VecDeque::new(),
            cancel_after_wait: None,
        };

        let error =
            await_target_connect(attempt, &dial_phase(CancellationToken::new())).unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Io {
                operation: "connecting to target",
                source
            } if source.kind() == io::ErrorKind::ConnectionRefused
        ));
    }

    #[test]
    fn socket_error_is_observed_even_when_no_readiness_edge_arrives() {
        let waits = Arc::new(AtomicUsize::new(0));
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(false)]),
            socket_errors: VecDeque::from([Ok(Some(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "refused before poll registration",
            )))]),
            peers: VecDeque::new(),
            cancel_after_wait: None,
        };

        let error =
            await_target_connect(attempt, &dial_phase(CancellationToken::new())).unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Io {
                operation: "connecting to target",
                source
            } if source.kind() == io::ErrorKind::ConnectionRefused
        ));
        assert_eq!(waits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn writable_event_may_still_report_a_pending_connection() {
        let waits = Arc::new(AtomicUsize::new(0));
        let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(true), Ok(true)]),
            socket_errors: VecDeque::from([Ok(None), Ok(None)]),
            peers: VecDeque::from([
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "spurious writable event",
                )),
                Ok(address),
            ]),
            cancel_after_wait: None,
        };

        let connected =
            await_target_connect(attempt, &dial_phase(CancellationToken::new())).unwrap();
        assert_eq!(connected, "connected");
        assert_eq!(waits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn interrupted_poll_rechecks_the_same_attempt() {
        let waits = Arc::new(AtomicUsize::new(0));
        let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::Interrupted, "signal")),
                Ok(true),
            ]),
            socket_errors: VecDeque::from([Ok(None)]),
            peers: VecDeque::from([Ok(address)]),
            cancel_after_wait: None,
        };

        let connected =
            await_target_connect(attempt, &dial_phase(CancellationToken::new())).unwrap();
        assert_eq!(connected, "connected");
        assert_eq!(waits.load(Ordering::Relaxed), 2);
    }
}
