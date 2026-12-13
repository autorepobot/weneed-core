// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Connection budgets, handshake timeouts and TLS policy shared by async listeners.

use std::error::Error;
use std::fmt;
use std::time::Duration;

use rustls::ProtocolVersion;
use weneed_config_adapter::TlsVersions;

/// Programmatic resource limits for the plaintext VLESS server listener.
///
/// These limits are deliberately not public JSON fields. The executable owner
/// must choose them from its local resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlainVlessServerPolicy {
    max_active_connections: usize,
    max_pending_handshakes: usize,
    cancellation_poll: Duration,
    handshake_timeout: Option<Duration>,
}

impl PlainVlessServerPolicy {
    /// Validates the listener's bounded connection and handshake budgets.
    ///
    /// # Errors
    /// Returns a typed policy error for zero limits, a handshake budget larger
    /// than the total connection budget, or a zero cancellation poll interval.
    pub fn new(
        max_active_connections: usize,
        max_pending_handshakes: usize,
        cancellation_poll: Duration,
    ) -> Result<Self, PlainVlessServerPolicyError> {
        if max_active_connections == 0 {
            return Err(PlainVlessServerPolicyError::ZeroActiveConnections);
        }
        if max_pending_handshakes == 0 {
            return Err(PlainVlessServerPolicyError::ZeroPendingHandshakes);
        }
        if max_pending_handshakes > max_active_connections {
            return Err(
                PlainVlessServerPolicyError::HandshakeLimitExceedsConnectionLimit {
                    handshakes: max_pending_handshakes,
                    connections: max_active_connections,
                },
            );
        }
        if cancellation_poll.is_zero() {
            return Err(PlainVlessServerPolicyError::ZeroCancellationPoll);
        }
        Ok(Self {
            max_active_connections,
            max_pending_handshakes,
            cancellation_poll,
            handshake_timeout: None,
        })
    }

    #[must_use]
    pub const fn max_active_connections(self) -> usize {
        self.max_active_connections
    }

    #[must_use]
    pub const fn max_pending_handshakes(self) -> usize {
        self.max_pending_handshakes
    }

    #[must_use]
    pub const fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }

    /// Applies an explicit owner-supplied limit to handshake protocol I/O,
    /// measured from accept rather than reset by each byte. The standalone
    /// constructor has no implicit budget. Resolver/dialer calls remain
    /// governed by their own contracts.
    ///
    /// # Errors
    /// Rejects a zero timeout.
    pub fn with_handshake_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, PlainVlessServerPolicyError> {
        if timeout.is_zero() {
            return Err(PlainVlessServerPolicyError::ZeroHandshakeTimeout);
        }
        self.handshake_timeout = Some(timeout);
        Ok(self)
    }

    #[must_use]
    pub const fn handshake_timeout(self) -> Option<Duration> {
        self.handshake_timeout
    }
}

/// Invalid programmatic plaintext VLESS server limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlainVlessServerPolicyError {
    ZeroActiveConnections,
    ZeroPendingHandshakes,
    HandshakeLimitExceedsConnectionLimit {
        handshakes: usize,
        connections: usize,
    },
    ZeroCancellationPoll,
    ZeroHandshakeTimeout,
}

impl fmt::Display for PlainVlessServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroActiveConnections => formatter
                .write_str("plaintext VLESS server active-connection limit must be non-zero"),
            Self::ZeroPendingHandshakes => formatter
                .write_str("plaintext VLESS server pending-handshake limit must be non-zero"),
            Self::HandshakeLimitExceedsConnectionLimit {
                handshakes,
                connections,
            } => write!(
                formatter,
                "plaintext VLESS server handshake limit {handshakes} exceeds connection limit {connections}"
            ),
            Self::ZeroCancellationPoll => {
                formatter.write_str("plaintext VLESS server cancellation poll must be non-zero")
            }
            Self::ZeroHandshakeTimeout => {
                formatter.write_str("plaintext VLESS server handshake timeout must be non-zero")
            }
        }
    }
}

impl Error for PlainVlessServerPolicyError {}

/// Connection limits, establishment deadline and directional close timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsVlessServerPolicy {
    limits: PlainVlessServerPolicy,
    establishment_timeout: Duration,
    close_timeout: Duration,
    versions: TlsVersions,
}

impl TlsVlessServerPolicy {
    pub(crate) const fn with_versions(self, versions: TlsVersions) -> Self {
        Self { versions, ..self }
    }

    /// Creates the policy. Establishment runs from accept through response
    /// flush; close starts only when ending this connection's send direction.
    ///
    /// # Errors
    /// Rejects zero budgets and invalid connection or handshake limits.
    pub fn new(
        max_active_connections: usize,
        max_pending_handshakes: usize,
        cancellation_poll: Duration,
        establishment_timeout: Duration,
        close_timeout: Duration,
    ) -> Result<Self, TlsVlessServerPolicyError> {
        if establishment_timeout.is_zero() {
            return Err(TlsVlessServerPolicyError::ZeroEstablishmentTimeout);
        }
        if close_timeout.is_zero() {
            return Err(TlsVlessServerPolicyError::ZeroCloseTimeout);
        }
        Ok(Self {
            limits: PlainVlessServerPolicy::new(
                max_active_connections,
                max_pending_handshakes,
                cancellation_poll,
            )
            .map_err(TlsVlessServerPolicyError::Limits)?,
            establishment_timeout,
            close_timeout,
            versions: TlsVersions::Tls13,
        })
    }

    #[must_use]
    pub const fn limits(self) -> PlainVlessServerPolicy {
        self.limits
    }

    #[must_use]
    pub const fn establishment_timeout(self) -> Duration {
        self.establishment_timeout
    }

    #[must_use]
    pub const fn close_timeout(self) -> Duration {
        self.close_timeout
    }

    #[must_use]
    pub fn accepts_tls_version(self, version: Option<ProtocolVersion>) -> bool {
        matches!(
            (self.versions, version),
            (
                TlsVersions::Tls12 | TlsVersions::Tls12And13,
                Some(ProtocolVersion::TLSv1_2)
            ) | (
                TlsVersions::Tls13 | TlsVersions::Tls12And13,
                Some(ProtocolVersion::TLSv1_3)
            )
        )
    }
}

/// Invalid explicit TLS server owner policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVlessServerPolicyError {
    Limits(PlainVlessServerPolicyError),
    ZeroEstablishmentTimeout,
    ZeroCloseTimeout,
}

impl fmt::Display for TlsVlessServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limits(error) => error.fmt(formatter),
            Self::ZeroEstablishmentTimeout => {
                formatter.write_str("TLS server establishment timeout must be nonzero")
            }
            Self::ZeroCloseTimeout => {
                formatter.write_str("TLS server directional close timeout must be nonzero")
            }
        }
    }
}

impl Error for TlsVlessServerPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_limits_reject_invalid_capacity_and_distinguish_timeout_sources() {
        let poll = Duration::from_millis(20);
        let timeout = Duration::from_secs(5);
        assert_eq!(
            TlsVlessServerPolicy::new(1, 2, poll, timeout, timeout),
            Err(TlsVlessServerPolicyError::Limits(
                PlainVlessServerPolicyError::HandshakeLimitExceedsConnectionLimit {
                    handshakes: 2,
                    connections: 1,
                },
            )),
        );
        assert_eq!(
            TlsVlessServerPolicy::new(2, 1, poll, Duration::ZERO, timeout),
            Err(TlsVlessServerPolicyError::ZeroEstablishmentTimeout),
        );
        assert_eq!(
            TlsVlessServerPolicy::new(2, 1, poll, timeout, Duration::ZERO),
            Err(TlsVlessServerPolicyError::ZeroCloseTimeout),
        );
    }

    #[test]
    fn selecting_tls_versions_preserves_admission_and_close_budgets() {
        let policy = TlsVlessServerPolicy::new(
            8,
            3,
            Duration::from_millis(10),
            Duration::from_secs(8),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(!policy.accepts_tls_version(Some(ProtocolVersion::TLSv1_2)));
        assert!(policy.accepts_tls_version(Some(ProtocolVersion::TLSv1_3)));
        let mixed = policy.with_versions(TlsVersions::Tls12And13);
        assert!(mixed.accepts_tls_version(Some(ProtocolVersion::TLSv1_2)));
        assert!(mixed.accepts_tls_version(Some(ProtocolVersion::TLSv1_3)));
        assert!(!mixed.accepts_tls_version(None));
        assert_eq!(mixed.limits(), policy.limits());
        assert_eq!(
            mixed.establishment_timeout(),
            policy.establishment_timeout()
        );
        assert_eq!(mixed.close_timeout(), policy.close_timeout());
    }
}
