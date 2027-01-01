// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Share only stable recovery facts across host and management transports.
use std::{fmt, io};

/// Outcome of the most recent failed cutover, separate from the candidate failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiReloadRecovery {
    Unchanged,
    ListenersResumed,
    Rebuilt,
    ChangesNotReproducible,
    PreparationFailed,
    RestartFailed,
    /// Release or rollback was not fully confirmed; affected old listeners may be unavailable.
    UncleanRollback,
    BindingsChanged,
    TimedOut,
    Unavailable,
    RebindFailed(io::ErrorKind),
    Stopping,
}

impl ApiReloadRecovery {
    /// Stable, non-sensitive host receipt.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::ListenersResumed => "listenersResumed",
            Self::Rebuilt => "rebuilt",
            Self::ChangesNotReproducible => "changesNotReproducible",
            Self::PreparationFailed => "preparationFailed",
            Self::RestartFailed => "restartFailed",
            Self::UncleanRollback => "uncleanRollback",
            Self::BindingsChanged => "bindingsChanged",
            Self::TimedOut => "timedOut",
            Self::Unavailable => "unavailable",
            Self::RebindFailed(_) => "rebindFailed",
            Self::Stopping => "stopping",
        }
    }
}

/// Stage that could not complete. Neither variant contains configuration or OS error text.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ApiCutoverFailure {
    Startup(Option<ApiReloadRecovery>),
    StatePublication(Option<ApiReloadRecovery>),
}

impl fmt::Display for ApiCutoverFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (stage, result) = match *self {
            Self::Startup(outcome) => ("candidate startup failed", outcome),
            Self::StatePublication(outcome) => ("candidate state publication failed", outcome),
        };
        let status = result.map_or("unknown", ApiReloadRecovery::as_str);
        write!(f, "{stage} (recovery={status})")
    }
}
