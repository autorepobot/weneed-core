// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(test)]
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use crate::deadline::ClientPhaseBudget;
use crate::{PlatformNetwork, PlatformNetworkPurpose, RealityClientRuntimeError};

/// # Errors
///
/// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
pub fn connect_tcp(
    platform: &PlatformNetwork,
    address: SocketAddr,
    source: Option<IpAddr>,
    phase: &ClientPhaseBudget,
) -> Result<TcpStream, RealityClientRuntimeError> {
    phase.remaining_at(Instant::now())?;
    platform
        .connect_tcp(
            PlatformNetworkPurpose::RealityTcp,
            address,
            source,
            phase.deadline(),
            phase.cancellation_poll(),
            phase.cancellation(),
        )
        .map_err(Into::into)
}

#[cfg(test)]
trait PendingConnect {
    type Connected;

    fn wait_for_event(&mut self, timeout: Duration) -> io::Result<bool>;
    fn take_error(&mut self) -> io::Result<Option<io::Error>>;
    fn peer_addr(&mut self) -> io::Result<SocketAddr>;
    fn finish(self) -> io::Result<Self::Connected>;
}

#[cfg(test)]
fn await_connect<A: PendingConnect>(
    mut attempt: A,
    phase: &ClientPhaseBudget,
) -> Result<A::Connected, RealityClientRuntimeError> {
    loop {
        let timeout = phase.io_slice_at(Instant::now())?;
        let ready = match attempt.wait_for_event(timeout) {
            Ok(ready) => ready,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                phase.remaining_at(Instant::now())?;
                continue;
            }
            Err(error) => {
                return Err(RealityClientRuntimeError::io(
                    "waiting for TCP connection",
                    error,
                ));
            }
        };
        phase.remaining_at(Instant::now())?;

        if let Some(error) = attempt
            .take_error()
            .map_err(|error| RealityClientRuntimeError::io("reading TCP connection error", error))?
        {
            return Err(RealityClientRuntimeError::io(
                "connecting TCP socket",
                error,
            ));
        }
        if !ready {
            continue;
        }
        match attempt.peer_addr() {
            Ok(_) => {
                phase.remaining_at(Instant::now())?;
                return attempt.finish().map_err(|error| {
                    RealityClientRuntimeError::io("finalizing TCP connection", error)
                });
            }
            Err(error) if is_connect_pending(&error) => {}
            Err(error) => {
                return Err(RealityClientRuntimeError::io(
                    "checking TCP connection completion",
                    error,
                ));
            }
        }
    }
}

#[cfg(test)]
fn is_connect_pending(error: &io::Error) -> bool {
    let kind_pending = matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    );
    #[cfg(unix)]
    {
        kind_pending
            || matches!(
                error.raw_os_error(),
                Some(libc::EINPROGRESS | libc::EALREADY)
            )
    }
    #[cfg(not(unix))]
    {
        kind_pending
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use weneed_reality_server_flight::CancellationToken;

    use crate::deadline::ClientConnectionLifetime;
    use crate::{RealityClientDeadlineError, RealityClientDeadlinePolicy, RealityClientPhase};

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
            self.peers
                .pop_front()
                .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::NotConnected, "pending")))
        }

        fn finish(self) -> io::Result<Self::Connected> {
            Ok("connected")
        }
    }

    fn phase(cancellation: CancellationToken) -> ClientPhaseBudget {
        let policy = RealityClientDeadlinePolicy::new(
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(10),
        )
        .unwrap();
        let now = Instant::now();
        ClientConnectionLifetime::new_at(now, policy, cancellation)
            .unwrap()
            .phase_at(RealityClientPhase::TcpDial, now)
            .unwrap()
    }

    #[test]
    fn cancellation_interrupts_one_attempt_without_redialing() {
        let cancellation = CancellationToken::new();
        let waits = Arc::new(AtomicUsize::new(0));
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(false)]),
            socket_errors: VecDeque::new(),
            peers: VecDeque::new(),
            cancel_after_wait: Some(cancellation.clone()),
        };
        let error = await_connect(attempt, &phase(cancellation)).unwrap_err();
        assert!(matches!(
            error,
            RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled {
                phase: RealityClientPhase::TcpDial
            })
        ));
        assert_eq!(waits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn socket_error_wins_over_readiness() {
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
        let error = await_connect(attempt, &phase(CancellationToken::new())).unwrap_err();
        assert!(matches!(
            error,
            RealityClientRuntimeError::Io {
                operation: "connecting TCP socket",
                source
            } if source.kind() == io::ErrorKind::ConnectionRefused
        ));
    }

    #[test]
    fn writable_event_still_requires_a_connected_peer() {
        let waits = Arc::new(AtomicUsize::new(0));
        let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let attempt = FakeAttempt {
            waits: Arc::clone(&waits),
            events: VecDeque::from([Ok(true), Ok(true)]),
            socket_errors: VecDeque::from([Ok(None), Ok(None)]),
            peers: VecDeque::from([
                Err(io::Error::new(io::ErrorKind::NotConnected, "spurious")),
                Ok(address),
            ]),
            cancel_after_wait: None,
        };
        assert_eq!(
            await_connect(attempt, &phase(CancellationToken::new())).unwrap(),
            "connected"
        );
        assert_eq!(waits.load(Ordering::Relaxed), 2);
    }
}
