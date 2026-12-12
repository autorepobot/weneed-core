// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned client socket mode for the synchronous relay. All three internal
//! handles retire with the relay; no borrowed frontend mode guard spans clones.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

use crate::SocksSessionError;

pub(super) struct RelayClientIo(TcpStream);

impl RelayClientIo {
    #[cfg_attr(
        not(windows),
        expect(
            clippy::unnecessary_wraps,
            reason = "The shared relay API preserves fallible Windows socket preparation; Unix keeps its existing socket mode"
        )
    )]
    pub(super) fn prepare(
        mut socket: TcpStream,
        cancellation: &CancellationToken,
    ) -> Result<Option<Self>, SocksSessionError> {
        #[cfg(windows)]
        if !prepare_windows(&mut socket, cancellation)? {
            return Ok(None);
        }
        #[cfg(not(windows))]
        let _ = (&mut socket, cancellation);
        Ok(Some(Self(socket)))
    }

    pub(super) fn socket(&self) -> &TcpStream {
        &self.0
    }

    pub(super) fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "Uniform adapter API preserves the fallible non-Windows timeout operation"
    )]
    pub(super) fn read_poll(&self, interval: Duration) -> io::Result<()> {
        #[cfg(windows)]
        let _ = interval;
        #[cfg(windows)]
        return Ok(());
        #[cfg(not(windows))]
        self.0.set_read_timeout(Some(interval))
    }

    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "Uniform adapter API preserves the fallible non-Windows timeout operation"
    )]
    pub(super) fn write_poll(&self, interval: Duration) -> io::Result<()> {
        #[cfg(windows)]
        let _ = interval;
        #[cfg(windows)]
        return Ok(());
        #[cfg(not(windows))]
        self.0.set_write_timeout(Some(interval))
    }

    pub(super) fn close_write(&self) -> io::Result<()> {
        self.0.shutdown(Shutdown::Write)
    }
}

impl Read for RelayClientIo {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.0.read(output)
    }
}

impl Write for RelayClientIo {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.0.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Clear blocking timeouts before the first clone. Production listener code
/// retains no other I/O alias. Socket mode also affects any alias a direct API
/// caller made before transferring this owned stream; it is never flipped back.
#[cfg(windows)]
pub(super) fn prepare_windows<S: crate::socks_frontend_io::FrontendSocket>(
    socket: &mut S,
    cancellation: &CancellationToken,
) -> Result<bool, SocksSessionError> {
    use crate::{SocksFrontendSocketFailure, SocksFrontendSocketOperation as Operation};
    for operation in [
        Operation::ClearReadTimeout,
        Operation::ClearWriteTimeout,
        Operation::EnterNonblocking,
    ] {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let result = match operation {
            Operation::ClearReadTimeout => socket.set_read_timeout(None),
            Operation::ClearWriteTimeout => socket.set_write_timeout(None),
            Operation::EnterNonblocking => socket.set_nonblocking(true),
            _ => unreachable!(),
        };
        // An actual failed control keeps its cause even if cancellation raced.
        result.map_err(|error| SocksSessionError::RelaySocketControl {
            failure: SocksFrontendSocketFailure {
                operation,
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
            },
        })?;
    }
    Ok(!cancellation.is_cancelled())
}

/// A requested software wait, not an OS scheduling bound or business deadline.
/// The caller rechecks its original cancellation/packet controls before retry.
pub(super) fn retry_io(
    nonblocking_client: bool,
    kind: io::ErrorKind,
    interval: Duration,
    wait: impl FnOnce(Duration),
) -> bool {
    match kind {
        io::ErrorKind::Interrupted => true,
        io::ErrorKind::WouldBlock => {
            if nonblocking_client {
                wait(interval);
            }
            true
        }
        io::ErrorKind::TimedOut => !nonblocking_client,
        _ => false,
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::SocksFrontendSocketOperation as Operation;
    use crate::socks_windows_frontend_test_support::{Event, TestClock, TestSocket};

    #[test]
    fn owned_preparation_clears_timeouts_without_restoring_mode() {
        let cancellation = CancellationToken::new();
        let clock = TestClock::new();
        let mut socket = TestSocket::new(&clock, &cancellation);
        assert!(prepare_windows(&mut socket, &cancellation).unwrap());
        assert_eq!(
            socket.events,
            [
                Event::ReadTimeout(None),
                Event::WriteTimeout(None),
                Event::Nonblocking(true)
            ]
        );
        assert!(socket.nonblocking);
    }

    #[test]
    fn cancelled_preparation_performs_no_control() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let clock = TestClock::new();
        let mut socket = TestSocket::new(&clock, &cancellation);
        assert!(!prepare_windows(&mut socket, &cancellation).unwrap());
        assert_eq!(socket.events, [] as [Event; 0]);
    }

    #[test]
    fn preparation_preserves_each_raw_failure_even_when_cancelled() {
        for operation in [
            Operation::ClearReadTimeout,
            Operation::ClearWriteTimeout,
            Operation::EnterNonblocking,
        ] {
            let cancellation = CancellationToken::new();
            let clock = TestClock::new();
            let mut socket = TestSocket::new(&clock, &cancellation);
            socket.failures.push((operation, 10022));
            socket.cancel_on_control_failure = true;
            assert_eq!(
                prepare_windows(&mut socket, &cancellation),
                Err(SocksSessionError::RelaySocketControl {
                    failure: crate::SocksFrontendSocketFailure {
                        operation,
                        kind: io::Error::from_raw_os_error(10022).kind(),
                        raw_os_error: Some(10022)
                    },
                })
            );
            assert!(cancellation.is_cancelled());
            assert!(!socket.events.contains(&Event::Nonblocking(false)));
            assert!(
                !socket
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::Read | Event::Write(_)))
            );
        }
    }

    #[test]
    fn client_wouldblock_waits_but_real_timeout_fails_and_target_policy_is_unchanged() {
        let interval = Duration::from_millis(1);
        let mut waits = Vec::new();
        for nonblocking in [true, false] {
            for kind in [
                io::ErrorKind::Interrupted,
                io::ErrorKind::WouldBlock,
                io::ErrorKind::TimedOut,
                io::ErrorKind::ConnectionReset,
            ] {
                let actual = retry_io(nonblocking, kind, interval, |value| waits.push(value));
                assert_eq!(
                    actual,
                    kind == io::ErrorKind::Interrupted
                        || kind == io::ErrorKind::WouldBlock
                        || (!nonblocking && kind == io::ErrorKind::TimedOut)
                );
            }
        }
        assert_eq!(waits, [interval]);
    }
}
