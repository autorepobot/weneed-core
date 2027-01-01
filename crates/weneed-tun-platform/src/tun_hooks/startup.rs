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

/// Internal carrier for the runtime-to-adapter boundary. The original
/// error remains the cause; diagnostics never decide whether reuse is safe.
#[derive(Debug)]
struct CoreStartError {
    primary: io::Error,
    rollback: SystemTunRollback,
    cleanup: Option<io::Error>,
}

impl fmt::Display for CoreStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.primary.fmt(f)?;
        if let Some(cleanup) = &self.cleanup {
            write!(f, "; TUN startup rollback was not clean ({cleanup})")?;
        }
        Ok(())
    }
}

impl std::error::Error for CoreStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.primary)
    }
}

/// The host can win the publication gate before its cancellation token
/// is signalled. Only inspect the primary cause in our own typed carriers.
fn cancelled_at_publication(mut error: &io::Error) -> bool {
    while let Some(inner) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<CoreStartError>())
    {
        error = &inner.primary;
    }
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<SystemTunStartError>())
        == Some(&SystemTunStartError::Cancelled)
}

impl SystemTunRollback {
    #[doc(hidden)]
    #[must_use]
    pub fn from_start_error(error: &io::Error) -> Option<Self> {
        error
            .get_ref()?
            .downcast_ref::<CoreStartError>()
            .map(|inner| inner.rollback)
    }

    #[doc(hidden)]
    #[must_use]
    pub fn attach(self, primary: io::Error, cleanup: Option<io::Error>) -> io::Error {
        let rollback =
            Self::from_start_error(&primary).map_or(self, |earlier| earlier.combine(self));
        io::Error::new(
            primary.kind(),
            CoreStartError {
                primary,
                rollback,
                cleanup,
            },
        )
    }

    fn combine(self, other: Self) -> Self {
        use SystemTunRollbackOutcome::{Complete, Incomplete, Panicked};
        Self {
            started_at: self.started_at.min(other.started_at),
            outcome: match (self.outcome, other.outcome) {
                (Panicked, _) | (_, Panicked) => Panicked,
                (Incomplete, _) | (_, Incomplete) => Incomplete,
                (Complete, Complete) => Complete,
            },
        }
    }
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
    /// Internal adapter entry. A failed core start has no running handle,
    /// but its completed rollback still counts against the host deadline.
    #[doc(hidden)]
    #[must_use]
    pub fn roll_back_io(
        error: &io::Error,
        cancelled: bool,
        shutdown: impl FnOnce() -> Result<(), SystemTunShutdownError>,
    ) -> Self {
        let cancelled = cancelled || cancelled_at_publication(error);
        let mut failure = Self::roll_back(error.kind(), cancelled, shutdown);
        if let Some(inner) = SystemTunRollback::from_start_error(error)
            && let Some(outer) = failure.rollback
        {
            failure.rollback = Some(inner.combine(outer));
        }
        failure
    }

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
#[path = "rollback_tests.rs"]
mod rollback_tests;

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
