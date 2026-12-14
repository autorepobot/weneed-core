// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::Duration;

use crate::SocksSessionPolicy;

const MAX_LISTENER_CAPACITY: usize = 65_536;

/// Validated listener admission, polling, session, and shutdown bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksListenerPolicy {
    max_pending_handshakes: usize,
    max_active_sessions: usize,
    accept_poll_interval: Duration,
    shutdown_timeout: Duration,
    session: SocksSessionPolicy,
}

impl SocksListenerPolicy {
    /// Maximum accepted listener session/handshake capacity supported by this policy.
    pub const MAX_CAPACITY: usize = MAX_LISTENER_CAPACITY;

    /// Validate all local listener resource and lifecycle bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero/excess capacity, zero polling/shutdown, or a shutdown bound
    /// shorter than a local cancellation poll.
    pub fn new(
        max_pending_handshakes: usize,
        max_active_sessions: usize,
        accept_poll_interval: Duration,
        shutdown_timeout: Duration,
        session: SocksSessionPolicy,
    ) -> Result<Self, SocksListenerPolicyError> {
        if max_pending_handshakes == 0 {
            return Err(SocksListenerPolicyError::ZeroPendingHandshakes);
        }
        if max_active_sessions == 0 {
            return Err(SocksListenerPolicyError::ZeroActiveSessions);
        }
        if max_pending_handshakes > MAX_LISTENER_CAPACITY {
            return Err(SocksListenerPolicyError::PendingHandshakesTooLarge);
        }
        if max_active_sessions > MAX_LISTENER_CAPACITY {
            return Err(SocksListenerPolicyError::ActiveSessionsTooLarge);
        }
        if accept_poll_interval.is_zero() {
            return Err(SocksListenerPolicyError::ZeroAcceptPollInterval);
        }
        if shutdown_timeout.is_zero() {
            return Err(SocksListenerPolicyError::ZeroShutdownTimeout);
        }
        let local_bound = accept_poll_interval
            .max(session.handshake().poll_interval())
            .max(session.relay_poll_interval());
        if shutdown_timeout < local_bound {
            return Err(SocksListenerPolicyError::ShutdownShorterThanLocalPoll);
        }
        Ok(Self {
            max_pending_handshakes,
            max_active_sessions,
            accept_poll_interval,
            shutdown_timeout,
            session,
        })
    }

    /// Return the per-connection session policy.
    #[must_use]
    pub const fn session(self) -> SocksSessionPolicy {
        self.session
    }

    /// Return the maximum number of connections still in SOCKS handshake.
    #[must_use]
    pub const fn max_pending_handshakes(self) -> usize {
        self.max_pending_handshakes
    }

    /// Return the maximum number of admitted sessions, including handshakes.
    #[must_use]
    pub const fn max_active_sessions(self) -> usize {
        self.max_active_sessions
    }

    /// Return the accept-loop cancellation polling interval.
    #[must_use]
    pub const fn accept_poll_interval(self) -> Duration {
        self.accept_poll_interval
    }

    /// Return the listener's complete cooperative shutdown bound.
    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }
}

/// Invalid bounded-listener policy categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksListenerPolicyError {
    ZeroPendingHandshakes,
    ZeroActiveSessions,
    PendingHandshakesTooLarge,
    ActiveSessionsTooLarge,
    ZeroAcceptPollInterval,
    ZeroShutdownTimeout,
    ShutdownShorterThanLocalPoll,
}

impl fmt::Display for SocksListenerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroPendingHandshakes => "SOCKS pending-handshake capacity must be nonzero",
            Self::ZeroActiveSessions => "SOCKS active-session capacity must be nonzero",
            Self::PendingHandshakesTooLarge => "SOCKS pending-handshake capacity is too large",
            Self::ActiveSessionsTooLarge => "SOCKS active-session capacity is too large",
            Self::ZeroAcceptPollInterval => "SOCKS accept poll interval must be nonzero",
            Self::ZeroShutdownTimeout => "SOCKS shutdown timeout must be nonzero",
            Self::ShutdownShorterThanLocalPoll => {
                "SOCKS shutdown timeout is shorter than a local cancellation poll"
            }
        })
    }
}

impl Error for SocksListenerPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_policy_rejects_unbounded_ownership() {
        let poll = Duration::from_millis(10);
        let timeout = Duration::from_secs(2);
        let handshake = crate::SocksHandshakePolicy::new(timeout, poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, timeout, poll).unwrap();
        for (pending, active, error) in [
            (0, 1, SocksListenerPolicyError::ZeroPendingHandshakes),
            (1, 0, SocksListenerPolicyError::ZeroActiveSessions),
            (
                MAX_LISTENER_CAPACITY + 1,
                1,
                SocksListenerPolicyError::PendingHandshakesTooLarge,
            ),
            (
                1,
                MAX_LISTENER_CAPACITY + 1,
                SocksListenerPolicyError::ActiveSessionsTooLarge,
            ),
        ] {
            assert_eq!(
                SocksListenerPolicy::new(pending, active, poll, timeout, session),
                Err(error)
            );
        }
    }
}
