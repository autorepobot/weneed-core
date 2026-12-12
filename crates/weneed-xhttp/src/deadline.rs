// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use crate::RealityClientDeadlineError;

/// A bounded phase of one physical Reality client connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityClientPhase {
    /// Construction of the absolute connection lifetime.
    Overall,
    /// One physical TCP connection attempt.
    TcpDial,
    /// The complete TLS handshake and Reality verification exchange.
    TlsHandshake,
}

impl fmt::Display for RealityClientPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Overall => "overall connection",
            Self::TcpDial => "TCP dial",
            Self::TlsHandshake => "TLS handshake",
        };
        formatter.write_str(name)
    }
}

/// Non-refreshing total and phase limits for a physical Reality connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityClientDeadlinePolicy {
    total: Duration,
    tcp_dial: Duration,
    tls_handshake: Duration,
    cancellation_poll: Duration,
}

impl RealityClientDeadlinePolicy {
    /// Creates a validated client deadline policy.
    ///
    /// Each phase receives `min(remaining total lifetime, phase limit)`. No
    /// successful read, write, or phase transition refreshes the total limit.
    ///
    /// # Errors
    ///
    /// Returns an error when any duration is zero.
    pub fn new(
        total: Duration,
        tcp_dial: Duration,
        tls_handshake: Duration,
        cancellation_poll: Duration,
    ) -> Result<Self, RealityClientPolicyError> {
        for (field, value) in [
            ("total", total),
            ("tcp_dial", tcp_dial),
            ("tls_handshake", tls_handshake),
            ("cancellation_poll", cancellation_poll),
        ] {
            if value.is_zero() {
                return Err(RealityClientPolicyError::ZeroDuration { field });
            }
        }
        Ok(Self {
            total,
            tcp_dial,
            tls_handshake,
            cancellation_poll,
        })
    }

    #[must_use]
    pub const fn total(self) -> Duration {
        self.total
    }

    #[must_use]
    pub const fn tcp_dial(self) -> Duration {
        self.tcp_dial
    }

    #[must_use]
    pub const fn tls_handshake(self) -> Duration {
        self.tls_handshake
    }

    #[must_use]
    pub const fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }
}

/// Invalid client deadline configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityClientPolicyError {
    /// A duration that controls progress or cancellation was zero.
    ZeroDuration { field: &'static str },
}

impl fmt::Display for RealityClientPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDuration { field } => write!(formatter, "{field} must be non-zero"),
        }
    }
}

impl Error for RealityClientPolicyError {}

#[derive(Clone, Debug)]
pub struct ClientConnectionLifetime {
    total_deadline: Instant,
    policy: RealityClientDeadlinePolicy,
    cancellation: CancellationToken,
}

impl ClientConnectionLifetime {
    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns `RealityClientDeadlineError` if validation, state transition, or transport execution fails.
    pub fn new_at(
        started_at: Instant,
        policy: RealityClientDeadlinePolicy,
        cancellation: CancellationToken,
    ) -> Result<Self, RealityClientDeadlineError> {
        Self::new_at_with_outer_deadline(started_at, policy, None, cancellation)
    }

    /// # Errors
    ///
    /// Returns `RealityClientDeadlineError` if validation, state transition, or transport execution fails.
    pub fn new_at_with_outer_deadline(
        started_at: Instant,
        policy: RealityClientDeadlinePolicy,
        outer_deadline: Option<Instant>,
        cancellation: CancellationToken,
    ) -> Result<Self, RealityClientDeadlineError> {
        let policy_deadline = started_at.checked_add(policy.total()).ok_or(
            RealityClientDeadlineError::DeadlineOverflow {
                phase: RealityClientPhase::Overall,
            },
        )?;
        let total_deadline =
            outer_deadline.map_or(policy_deadline, |outer| outer.min(policy_deadline));
        Ok(Self {
            total_deadline,
            policy,
            cancellation,
        })
    }

    /// # Errors
    ///
    /// Returns `RealityClientDeadlineError` if validation, state transition, or transport execution fails.
    pub fn phase_at(
        &self,
        phase: RealityClientPhase,
        started_at: Instant,
    ) -> Result<ClientPhaseBudget, RealityClientDeadlineError> {
        self.check_total_at(phase, started_at)?;
        let phase_limit = match phase {
            RealityClientPhase::TcpDial => self.policy.tcp_dial(),
            RealityClientPhase::TlsHandshake => self.policy.tls_handshake(),
            RealityClientPhase::Overall => self.policy.total(),
        };
        let phase_deadline = started_at
            .checked_add(phase_limit)
            .ok_or(RealityClientDeadlineError::DeadlineOverflow { phase })?;
        Ok(ClientPhaseBudget {
            phase,
            deadline: self.total_deadline.min(phase_deadline),
            cancellation_poll: self.policy.cancellation_poll(),
            cancellation: self.cancellation.clone(),
        })
    }

    fn check_total_at(
        &self,
        phase: RealityClientPhase,
        now: Instant,
    ) -> Result<(), RealityClientDeadlineError> {
        if self.cancellation.is_cancelled() {
            return Err(RealityClientDeadlineError::Cancelled { phase });
        }
        if now >= self.total_deadline {
            return Err(RealityClientDeadlineError::Expired { phase });
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ClientPhaseBudget {
    phase: RealityClientPhase,
    deadline: Instant,
    cancellation_poll: Duration,
    cancellation: CancellationToken,
}

impl ClientPhaseBudget {
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    #[must_use]
    pub const fn cancellation_poll(&self) -> Duration {
        self.cancellation_poll
    }

    #[must_use]
    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// # Errors
    ///
    /// Returns `RealityClientDeadlineError` if validation, state transition, or transport execution fails.
    pub fn remaining_at(
        &self,
        now: Instant,
    ) -> Result<Duration, RealityClientDeadlineError> {
        if self.cancellation.is_cancelled() {
            return Err(RealityClientDeadlineError::Cancelled { phase: self.phase });
        }
        if now >= self.deadline {
            return Err(RealityClientDeadlineError::Expired { phase: self.phase });
        }
        Ok(self.deadline.duration_since(now))
    }

    /// # Errors
    ///
    /// Returns `RealityClientDeadlineError` if validation, state transition, or transport execution fails.
    pub fn io_slice_at(&self, now: Instant) -> Result<Duration, RealityClientDeadlineError> {
        Ok(self.remaining_at(now)?.min(self.cancellation_poll))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RealityClientDeadlinePolicy {
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_millis(25),
        )
        .unwrap()
    }

    #[test]
    fn rejects_every_zero_duration() {
        let nonzero = Duration::from_secs(1);
        for values in [
            [Duration::ZERO, nonzero, nonzero, nonzero],
            [nonzero, Duration::ZERO, nonzero, nonzero],
            [nonzero, nonzero, Duration::ZERO, nonzero],
            [nonzero, nonzero, nonzero, Duration::ZERO],
        ] {
            assert!(
                RealityClientDeadlinePolicy::new(values[0], values[1], values[2], values[3])
                    .is_err()
            );
        }
    }

    #[test]
    fn phase_transition_never_refreshes_the_total_deadline() {
        let start = Instant::now();
        let lifetime =
            ClientConnectionLifetime::new_at(start, policy(), CancellationToken::new()).unwrap();
        let dial = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .unwrap();
        assert_eq!(dial.remaining_at(start).unwrap(), Duration::from_secs(4));

        let handshake_start = start + Duration::from_secs(3);
        let handshake = lifetime
            .phase_at(RealityClientPhase::TlsHandshake, handshake_start)
            .unwrap();
        assert_eq!(
            handshake.remaining_at(handshake_start).unwrap(),
            Duration::from_secs(7)
        );
        assert!(matches!(
            handshake.remaining_at(start + Duration::from_secs(10)),
            Err(RealityClientDeadlineError::Expired {
                phase: RealityClientPhase::TlsHandshake
            })
        ));
    }

    #[test]
    fn cancellation_is_checked_before_expiration() {
        let start = Instant::now();
        let cancellation = CancellationToken::new();
        let lifetime =
            ClientConnectionLifetime::new_at(start, policy(), cancellation.clone()).unwrap();
        let phase = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .unwrap();
        cancellation.cancel();
        assert!(matches!(
            phase.remaining_at(start + Duration::from_secs(20)),
            Err(RealityClientDeadlineError::Cancelled {
                phase: RealityClientPhase::TcpDial
            })
        ));
    }

    #[test]
    fn caller_deadline_clamps_every_connection_phase_without_refresh() {
        let start = Instant::now();
        let outer = start + Duration::from_secs(2);
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            start,
            policy(),
            Some(outer),
            CancellationToken::new(),
        )
        .unwrap();
        let dial = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .unwrap();
        assert_eq!(dial.deadline(), outer);
        let handshake = lifetime
            .phase_at(
                RealityClientPhase::TlsHandshake,
                start + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(handshake.deadline(), outer);
        assert!(matches!(
            handshake.remaining_at(outer),
            Err(RealityClientDeadlineError::Expired {
                phase: RealityClientPhase::TlsHandshake
            })
        ));
    }
}
