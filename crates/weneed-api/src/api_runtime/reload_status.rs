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

/// Stage that could not complete. Only stable facts are exposed to remote callers.
/// When a forced cutover had no plan, report that fact separately from any
/// subsequent failure to confirm rollback of the candidate.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ApiCutoverFailure {
    Startup(Option<ApiReloadRecovery>),
    StatePublication(Option<ApiReloadRecovery>),
    UnrecoveredStartup {
        reason: ApiReloadRecovery,
        outcome: ApiReloadRecovery,
        listeners_only: bool,
    },
    UnrecoveredStatePublication {
        reason: ApiReloadRecovery,
        outcome: ApiReloadRecovery,
        listeners_only: bool,
    },
}

impl fmt::Display for ApiCutoverFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (stage, result, missing) = match *self {
            Self::Startup(outcome) => ("startup", outcome, None),
            Self::StatePublication(outcome) => ("state publication", outcome, None),
            Self::UnrecoveredStartup { reason, outcome, listeners_only } => {
                ("startup", Some(outcome), Some((reason, listeners_only)))
            }
            Self::UnrecoveredStatePublication { reason, outcome, listeners_only } => {
                ("state publication", Some(outcome), Some((reason, listeners_only)))
            }
        };
        let status = result.map_or("unknown", ApiReloadRecovery::as_str);
        write!(f, "candidate {stage} failed (recovery={status})")?;
        if let Some((reason, listeners_only)) = missing {
            let loss = if listeners_only {
                "stream listeners unavailable, previous generation retained"
            } else {
                "service unavailable"
            };
            write!(f, ", {loss} (no recovery plan: {})", reason.as_str())?;
        }
        Ok(())
    }
}
