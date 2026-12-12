// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::{CancellationToken, FlightError, FlightLifetime};

use crate::{DeadlineError, RuntimeError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlightPhase {
    ClientHello,
    TargetDial,
    TargetObservation,
    AuthenticatedHandshake,
    FallbackHandoff,
}

impl fmt::Display for FlightPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ClientHello => "ClientHello capture",
            Self::TargetDial => "target dial",
            Self::TargetObservation => "target observation",
            Self::AuthenticatedHandshake => "authenticated Reality handshake",
            Self::FallbackHandoff => "fallback handoff",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlightDeadlinePolicy {
    total: Duration,
    client_hello: Duration,
    target_dial: Duration,
    target_observation: Duration,
    authenticated_handshake: Duration,
    fallback_handoff: Duration,
    cancellation_poll: Duration,
}

impl FlightDeadlinePolicy {
    /// Creates one explicit, non-refreshing handshake deadline policy.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidPolicy`] when any duration is zero or
    /// when the policy cannot be represented by the platform clock.
    pub fn new(
        total: Duration,
        client_hello: Duration,
        target_dial: Duration,
        target_observation: Duration,
        authenticated_handshake: Duration,
        fallback_handoff: Duration,
        cancellation_poll: Duration,
    ) -> Result<Self, RuntimeError> {
        if total.is_zero() {
            return Err(RuntimeError::InvalidPolicy(
                "total deadline must be non-zero",
            ));
        }
        if client_hello.is_zero()
            || target_dial.is_zero()
            || target_observation.is_zero()
            || authenticated_handshake.is_zero()
            || fallback_handoff.is_zero()
        {
            return Err(RuntimeError::InvalidPolicy(
                "every phase deadline must be non-zero",
            ));
        }
        if cancellation_poll.is_zero() {
            return Err(RuntimeError::InvalidPolicy(
                "cancellation poll interval must be non-zero",
            ));
        }
        Ok(Self {
            total,
            client_hello,
            target_dial,
            target_observation,
            authenticated_handshake,
            fallback_handoff,
            cancellation_poll,
        })
    }

    fn phase_duration(self, phase: FlightPhase) -> Duration {
        match phase {
            FlightPhase::ClientHello => self.client_hello,
            FlightPhase::TargetDial => self.target_dial,
            FlightPhase::TargetObservation => self.target_observation,
            FlightPhase::AuthenticatedHandshake => self.authenticated_handshake,
            FlightPhase::FallbackHandoff => self.fallback_handoff,
        }
    }

    pub(crate) fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }
}

#[derive(Clone, Debug)]
pub struct ConnectionLifetime {
    flight: FlightLifetime,
    policy: FlightDeadlinePolicy,
}

impl ConnectionLifetime {
    /// Anchors the total deadline to the original connection start instant.
    ///
    /// # Errors
    ///
    /// Returns an invalid-policy error if the total deadline overflows `Instant`.
    pub fn new_at(
        started_at: Instant,
        policy: FlightDeadlinePolicy,
        cancellation: CancellationToken,
    ) -> Result<Self, RuntimeError> {
        let deadline = started_at
            .checked_add(policy.total)
            .ok_or(RuntimeError::InvalidPolicy(
                "total deadline overflows Instant",
            ))?;
        Ok(Self {
            flight: FlightLifetime::new(deadline, cancellation),
            policy,
        })
    }

    /// Starts a local phase budget capped by the original total deadline.
    ///
    /// # Errors
    ///
    /// Returns a cancellation or total-expiry error if the connection lifetime
    /// has ended, or an invalid-policy error if the phase deadline overflows.
    pub fn phase_at(
        &self,
        phase: FlightPhase,
        started_at: Instant,
    ) -> Result<PhaseBudget, RuntimeError> {
        map_flight_check(&self.flight, phase, started_at)?;
        let local = started_at
            .checked_add(self.policy.phase_duration(phase))
            .ok_or(RuntimeError::InvalidPolicy(
                "phase deadline overflows Instant",
            ))?;
        Ok(PhaseBudget {
            phase,
            deadline: local.min(self.flight.deadline()),
            flight: self.flight.clone(),
            cancellation_poll: self.policy.cancellation_poll,
        })
    }

    #[must_use]
    pub fn flight(&self) -> &FlightLifetime {
        &self.flight
    }

    /// Checks only the original total lifetime, using the old successor phase
    /// for diagnostics without starting that phase's local budget.
    #[must_use]
    pub fn total_budget(&self, phase: FlightPhase) -> PhaseBudget {
        PhaseBudget {
            phase,
            deadline: self.flight.deadline(),
            flight: self.flight.clone(),
            cancellation_poll: self.policy.cancellation_poll,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PhaseBudget {
    phase: FlightPhase,
    deadline: Instant,
    flight: FlightLifetime,
    cancellation_poll: Duration,
}

impl PhaseBudget {
    #[must_use]
    pub fn phase(&self) -> FlightPhase { self.phase }

    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) const fn cancellation_poll(&self) -> Duration {
        self.cancellation_poll
    }

    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        self.flight.cancellation()
    }

    /// Returns the remaining time without refreshing either absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns the original cancellation or total-expiry error, or a phase-expiry
    /// error when the local deadline has elapsed.
    pub fn remaining_at(&self, now: Instant) -> Result<Duration, RuntimeError> {
        map_flight_check(&self.flight, self.phase, now)?;
        if now >= self.deadline {
            return Err(RuntimeError::Deadline(DeadlineError::PhaseExpired {
                phase: self.phase,
            }));
        }
        Ok(self.deadline.duration_since(now))
    }

    pub(crate) fn io_slice_at(&self, now: Instant) -> Result<Duration, RuntimeError> {
        Ok(self.remaining_at(now)?.min(self.cancellation_poll))
    }
}

fn map_flight_check(
    flight: &FlightLifetime,
    phase: FlightPhase,
    now: Instant,
) -> Result<(), RuntimeError> {
    match flight.check_at(now) {
        Ok(()) => Ok(()),
        Err(FlightError::Cancelled) => {
            Err(RuntimeError::Deadline(DeadlineError::Cancelled { phase }))
        }
        Err(FlightError::DeadlineExceeded) => {
            Err(RuntimeError::Deadline(DeadlineError::TotalExpired {
                phase,
            }))
        }
        Err(error) => Err(RuntimeError::TargetFlight(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FlightDeadlinePolicy {
        FlightDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(3),
            Duration::from_secs(4),
            Duration::from_secs(5),
            Duration::from_secs(6),
            Duration::from_secs(2),
            Duration::from_millis(250),
        )
        .unwrap()
    }

    #[test]
    fn phase_progress_never_refreshes_the_total_deadline() {
        let start = Instant::now();
        let lifetime =
            ConnectionLifetime::new_at(start, policy(), CancellationToken::new()).unwrap();
        let observation = lifetime
            .phase_at(
                FlightPhase::TargetObservation,
                start + Duration::from_secs(4),
            )
            .unwrap();

        assert_eq!(
            observation.deadline(),
            start + Duration::from_secs(9),
            "phase-local limit should be earlier than the total limit",
        );
        assert_eq!(
            observation
                .remaining_at(start + Duration::from_secs(8))
                .unwrap(),
            Duration::from_secs(1)
        );

        let handshake = lifetime
            .phase_at(
                FlightPhase::AuthenticatedHandshake,
                start + Duration::from_secs(8),
            )
            .unwrap();
        assert_eq!(handshake.deadline(), start + Duration::from_secs(10));
        assert!(matches!(
            handshake
                .remaining_at(start + Duration::from_secs(10))
                .unwrap_err(),
            RuntimeError::Deadline(DeadlineError::TotalExpired {
                phase: FlightPhase::AuthenticatedHandshake
            })
        ));
    }

    #[test]
    fn cancellation_poll_only_shortens_individual_io_waits() {
        let start = Instant::now();
        let lifetime =
            ConnectionLifetime::new_at(start, policy(), CancellationToken::new()).unwrap();
        let phase = lifetime.phase_at(FlightPhase::TargetDial, start).unwrap();
        assert_eq!(
            phase.io_slice_at(start).unwrap(),
            Duration::from_millis(250)
        );
        assert_eq!(
            phase.remaining_at(start + Duration::from_secs(1)).unwrap(),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn phase_expiry_and_cancellation_remain_distinct() {
        let start = Instant::now();
        let cancellation = CancellationToken::new();
        let lifetime = ConnectionLifetime::new_at(start, policy(), cancellation.clone()).unwrap();
        let phase = lifetime.phase_at(FlightPhase::ClientHello, start).unwrap();
        assert!(matches!(
            phase
                .remaining_at(start + Duration::from_secs(3))
                .unwrap_err(),
            RuntimeError::Deadline(DeadlineError::PhaseExpired {
                phase: FlightPhase::ClientHello
            })
        ));

        let phase = lifetime.phase_at(FlightPhase::TargetDial, start).unwrap();
        cancellation.cancel();
        assert!(matches!(
            phase.remaining_at(start).unwrap_err(),
            RuntimeError::Deadline(DeadlineError::Cancelled {
                phase: FlightPhase::TargetDial
            })
        ));
    }

    #[test]
    fn authentication_budget_uses_only_total_and_old_successor_label() {
        let start = Instant::now();
        let lifetime = ConnectionLifetime::new_at(start, policy(), CancellationToken::new()).unwrap();
        let hello = lifetime.phase_at(FlightPhase::ClientHello, start).unwrap();
        let after_hello = start + Duration::from_secs(4);
        assert!(hello.remaining_at(after_hello).is_err());
        let authentication = lifetime.total_budget(FlightPhase::TargetDial);
        assert_eq!(authentication.remaining_at(after_hello).unwrap(), Duration::from_secs(6));
        let dial = lifetime.phase_at(FlightPhase::TargetDial, after_hello).unwrap();
        assert_eq!(dial.deadline(), start + Duration::from_secs(8));
        assert!(matches!(authentication.remaining_at(start + Duration::from_secs(10)),
            Err(RuntimeError::Deadline(DeadlineError::TotalExpired { phase: FlightPhase::TargetDial }))));
    }

    #[test]
    fn zero_durations_are_rejected() {
        assert!(matches!(
            FlightDeadlinePolicy::new(
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_millis(1),
            ),
            Err(RuntimeError::InvalidPolicy(
                "total deadline must be non-zero"
            ))
        ));
    }
}
