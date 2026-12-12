// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Instant;

use crate::{PhaseBudget, RuntimeError};

pub(crate) fn read_with_budget(
    stream: &mut TcpStream,
    output: &mut [u8],
    budget: &PhaseBudget,
    operation: &'static str,
) -> Result<usize, RuntimeError> {
    loop {
        let timeout = budget.io_slice_at(Instant::now())?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting socket read timeout", error))?;
        match stream.read(output) {
            Ok(read) => return Ok(read),
            Err(error) if is_retryable_io(&error) => {
                budget.remaining_at(Instant::now())?;
            }
            Err(error) => return Err(RuntimeError::io(operation, error)),
        }
    }
}

pub(crate) fn write_all_with_budget(
    stream: &mut TcpStream,
    mut input: &[u8],
    budget: &PhaseBudget,
    operation: &'static str,
) -> Result<(), RuntimeError> {
    while !input.is_empty() {
        let timeout = budget.io_slice_at(Instant::now())?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting socket write timeout", error))?;
        match stream.write(input) {
            Ok(0) => {
                return Err(RuntimeError::io(
                    operation,
                    io::Error::new(io::ErrorKind::WriteZero, "socket write returned zero"),
                ));
            }
            Ok(written) => {
                input = input.get(written..).ok_or_else(|| {
                    RuntimeError::io(
                        operation,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "socket write exceeded input slice",
                        ),
                    )
                })?;
            }
            Err(error) if is_retryable_io(&error) => {
                budget.remaining_at(Instant::now())?;
            }
            Err(error) => return Err(RuntimeError::io(operation, error)),
        }
    }
    Ok(())
}

pub(crate) fn clear_temporary_deadlines(stream: &TcpStream) -> Result<(), RuntimeError> {
    ignore_peer_closed_sockopt(stream.set_read_timeout(None))
        .map_err(|error| RuntimeError::io("clearing socket read timeout", error))?;
    ignore_peer_closed_sockopt(stream.set_write_timeout(None))
        .map_err(|error| RuntimeError::io("clearing socket write timeout", error))
}

/// Recognizes OS socket-option errors that indicate the peer has already torn
/// down the TCP connection while the local endpoint is still configuring
/// timeouts (including Darwin XNU `EINVAL` on `SO_RCVTIMEO`/`SO_SNDTIMEO`).
///
/// Synthetic `InvalidInput` errors without a raw OS errno (such as Rust stdlib
/// rejecting `Duration::ZERO`) are never matched.
pub(crate) fn is_peer_closed_sockopt_error(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    let apple_closed_socket = error.raw_os_error() == Some(libc::EINVAL);
    #[cfg(not(target_vendor = "apple"))]
    let apple_closed_socket = false;

    matches!(
        error.kind(),
        io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    ) || apple_closed_socket
}

pub(crate) fn ignore_peer_closed_sockopt(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if is_peer_closed_sockopt_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn is_retryable_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use weneed_reality_server_flight::CancellationToken;

    use super::*;
    use crate::{ConnectionLifetime, FlightDeadlinePolicy, FlightPhase};

    fn phase(start: Instant, cancellation: CancellationToken) -> PhaseBudget {
        let policy = FlightDeadlinePolicy::new(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(20),
        )
        .unwrap();
        ConnectionLifetime::new_at(start, policy, cancellation)
            .unwrap()
            .phase_at(FlightPhase::ClientHello, start)
            .unwrap()
    }

    #[test]
    fn read_wait_is_cancelled_without_refreshing_phase_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let mut client = TcpStream::connect(address).unwrap();
        let cancellation = CancellationToken::new();
        let budget = phase(Instant::now(), cancellation.clone());
        let cancel_worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            cancellation.cancel();
        });

        let error = read_with_budget(&mut client, &mut [0u8; 1], &budget, "test read").unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Deadline(crate::DeadlineError::Cancelled {
                phase: FlightPhase::ClientHello
            })
        ));
        cancel_worker.join().unwrap();
        peer.join().unwrap();
    }

    #[test]
    fn transient_socket_errors_are_retryable() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Interrupted,
        ] {
            assert!(is_retryable_io(&io::Error::from(kind)));
        }
        assert!(!is_retryable_io(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
    }

    #[test]
    fn peer_closed_sockopt_error_distinguishes_teardown_from_invalid_input() {
        for kind in [
            io::ErrorKind::NotConnected,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(is_peer_closed_sockopt_error(&io::Error::from(kind)));
        }
        #[cfg(target_vendor = "apple")]
        assert!(is_peer_closed_sockopt_error(&io::Error::from_raw_os_error(
            libc::EINVAL
        )));
        for error in [
            io::Error::new(io::ErrorKind::InvalidInput, "zero timeout"),
            io::Error::from(io::ErrorKind::TimedOut),
            io::Error::from(io::ErrorKind::WouldBlock),
        ] {
            assert!(!is_peer_closed_sockopt_error(&error));
        }
    }
}
