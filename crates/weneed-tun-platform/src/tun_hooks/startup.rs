// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A failed adapter start can have two independent outcomes. An I/O error
//! explains startup, but only rollback can establish that binding is safe.

use super::{LogRuntime, SystemTunShutdownError, SystemTunStartError};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Instant;

pub struct StartedSystemTun<M, O> {
    pub owner: O,
    pub bound_listener_addrs: Box<[SocketAddr]>,
    pub bound_api_addrs: Box<[SocketAddr]>,
    pub host_meta: M,
    pub log_runtime: Arc<LogRuntime>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemTunRollbackOutcome {
    Complete,
    Incomplete,
    Panicked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemTunRollback {
    pub started_at: Instant,
    pub outcome: SystemTunRollbackOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemTunStartFailure {
    pub cause: SystemTunStartError,
    /// Absent only if the adapter failed before taking ownership.
    pub rollback: Option<SystemTunRollback>,
}

impl From<SystemTunStartError> for SystemTunStartFailure {
    fn from(cause: SystemTunStartError) -> Self {
        Self {
            cause,
            rollback: None,
        }
    }
}

impl SystemTunStartFailure {
    /// Run rollback before returning control to the caller. The owner is
    /// consumed once and a panic never permits a second shutdown attempt.
    #[must_use]
    pub fn roll_back(
        kind: io::ErrorKind,
        cancelled: bool,
        shutdown: impl FnOnce() -> Result<(), SystemTunShutdownError>,
    ) -> Self {
        let cause = if kind == io::ErrorKind::Interrupted && cancelled {
            SystemTunStartError::Cancelled
        } else {
            SystemTunStartError::Io { kind }
        };
        let started_at = Instant::now();
        let outcome = match catch_unwind(AssertUnwindSafe(shutdown)) {
            Ok(Ok(())) => SystemTunRollbackOutcome::Complete,
            Ok(Err(SystemTunShutdownError)) => SystemTunRollbackOutcome::Incomplete,
            Err(_) => SystemTunRollbackOutcome::Panicked,
        };
        Self {
            cause,
            rollback: Some(SystemTunRollback {
                started_at,
                outcome,
            }),
        }
    }
}

impl fmt::Display for SystemTunStartFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.fmt(f)?;
        match self.rollback.map(|attempt| attempt.outcome) {
            Some(SystemTunRollbackOutcome::Incomplete) => f.write_str(" (TUN rollback incomplete)"),
            Some(SystemTunRollbackOutcome::Panicked) => f.write_str(" (TUN rollback panicked)"),
            Some(SystemTunRollbackOutcome::Complete) | None => Ok(()),
        }
    }
}

impl std::error::Error for SystemTunStartFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_is_attempted_once_and_cannot_replace_the_original_error() {
        let kind = io::ErrorKind::PermissionDenied;
        let early = SystemTunStartFailure::from(SystemTunStartError::Io { kind });
        assert!(early.rollback.is_none());
        for (error, cancelled, expected) in [
            (kind, true, early.cause),
            (kind, false, early.cause),
            (
                io::ErrorKind::Interrupted,
                true,
                SystemTunStartError::Cancelled,
            ),
            (
                io::ErrorKind::Interrupted,
                false,
                SystemTunStartError::Io {
                    kind: io::ErrorKind::Interrupted,
                },
            ),
        ] {
            for outcome in [
                SystemTunRollbackOutcome::Complete,
                SystemTunRollbackOutcome::Incomplete,
                SystemTunRollbackOutcome::Panicked,
            ] {
                let mut calls = 0;
                let failure = SystemTunStartFailure::roll_back(error, cancelled, || {
                    calls += 1;
                    match outcome {
                        SystemTunRollbackOutcome::Complete => Ok(()),
                        SystemTunRollbackOutcome::Incomplete => Err(SystemTunShutdownError),
                        SystemTunRollbackOutcome::Panicked => panic!("simulated cleanup panic"),
                    }
                });
                assert_eq!(calls, 1);
                assert_eq!(failure.cause, expected);
                assert_eq!(failure.rollback.expect("shutdown receipt").outcome, outcome);
            }
        }
    }
}
