// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::Duration;

use crate::SocksHandshakePolicy;
pub use weneed_stream_transport::socks_types::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

/// Validated fixed handshake/establishment budgets and relay cancellation poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksSessionPolicy {
    handshake: SocksHandshakePolicy,
    establishment_timeout: Duration,
    relay_poll_interval: Duration,
}

impl SocksSessionPolicy {
    /// Build one non-refreshing connection policy.
    ///
    /// # Errors
    ///
    /// Rejects an establishment budget shorter than the handshake budget or
    /// a zero relay cancellation interval.
    pub fn new(
        handshake: SocksHandshakePolicy,
        establishment_timeout: Duration,
        relay_poll_interval: Duration,
    ) -> Result<Self, SocksSessionPolicyError> {
        if establishment_timeout < handshake.timeout() {
            return Err(SocksSessionPolicyError::EstablishmentShorterThanHandshake);
        }
        if relay_poll_interval.is_zero() {
            return Err(SocksSessionPolicyError::ZeroRelayPollInterval);
        }
        Ok(Self {
            handshake,
            establishment_timeout,
            relay_poll_interval,
        })
    }

    /// Return the independently validated SOCKS handshake policy.
    #[must_use]
    pub const fn handshake(self) -> SocksHandshakePolicy {
        self.handshake
    }

    /// Return the total admission-to-outbound/reply budget.
    #[must_use]
    pub const fn establishment_timeout(self) -> Duration {
        self.establishment_timeout
    }

    /// Return the relay poll interval. Windows client I/O requests software
    /// waits of this length; scheduling can delay their return.
    #[must_use]
    pub const fn relay_poll_interval(self) -> Duration {
        self.relay_poll_interval
    }
}

/// Invalid SOCKS session policy categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksSessionPolicyError {
    /// The outer establishment budget could expire during a legal handshake.
    EstablishmentShorterThanHandshake,
    /// An established relay could not observe cancellation.
    ZeroRelayPollInterval,
}

impl fmt::Display for SocksSessionPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EstablishmentShorterThanHandshake => {
                "SOCKS establishment timeout is shorter than its handshake timeout"
            }
            Self::ZeroRelayPollInterval => "SOCKS relay poll interval must be nonzero",
        })
    }
}

impl Error for SocksSessionPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST_POLL: Duration = Duration::from_millis(10);
    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    #[test]
    fn session_policy_rejects_refreshable_or_unobservable_lifetimes() {
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), TEST_POLL).unwrap();
        assert_eq!(
            SocksSessionPolicy::new(handshake, Duration::from_secs(1), TEST_POLL).unwrap_err(),
            SocksSessionPolicyError::EstablishmentShorterThanHandshake
        );
        assert_eq!(
            SocksSessionPolicy::new(handshake, TEST_TIMEOUT, Duration::ZERO).unwrap_err(),
            SocksSessionPolicyError::ZeroRelayPollInterval
        );
    }
}
