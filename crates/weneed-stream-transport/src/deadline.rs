// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use crate::RealityClientDeadlineError;

/// Bounds a phase by an already representable outer deadline.
///
/// If the phase deadline overflows `Instant`, the outer deadline is necessarily
/// the earlier bound and remains the correct result.
#[must_use]
pub fn constrain_deadline(outer: Instant, started: Instant, phase: Duration) -> Instant {
    started
        .checked_add(phase)
        .map_or(outer, |candidate| outer.min(candidate))
}

// Tokio rounds a deadline up by up to 999,999 ns before converting it to
// ticks. Reserve one whole second on both the exact and saturated paths.
const TIMER_HEADROOM: Duration = Duration::from_secs(1);

/// Preserves the requested duration if safe for timer registration, otherwise
/// caps it at the last safe whole-second offset from the start.
#[must_use]
pub fn deadline_at_or_latest(started: Instant, timeout: Duration) -> Instant {
    let safe_deadline = |offset| {
        started
            .checked_add(offset)
            .filter(|candidate| candidate.checked_add(TIMER_HEADROOM).is_some())
    };
    if let Some(deadline) = safe_deadline(timeout) {
        return deadline;
    }
    // A synthetic start inside the reserved margin has no safe future deadline.
    if started.checked_add(TIMER_HEADROOM).is_none() {
        return started.checked_sub(TIMER_HEADROOM).unwrap_or(started);
    }
    let mut latest = started;
    let mut low = 0_u64;
    let mut high = timeout.as_secs();
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if let Some(candidate) = safe_deadline(Duration::from_secs(middle)) {
            latest = candidate;
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    latest
}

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

    #[test]
    fn outer_deadline_bounds_finite_and_overflowing_phase_durations() {
        let started = Instant::now();
        let outer = started
            .checked_add(Duration::from_secs(5))
            .expect("five-second test deadline must be representable");
        let earlier = started
            .checked_add(Duration::from_secs(1))
            .expect("one-second test deadline must be representable");
        assert!(started.checked_add(Duration::MAX).is_none());
        assert_eq!(
            constrain_deadline(outer, started, Duration::from_secs(1)),
            earlier
        );
        assert_eq!(
            constrain_deadline(outer, started, Duration::from_secs(10)),
            outer
        );
        assert_eq!(constrain_deadline(outer, started, Duration::MAX), outer);
    }

    #[test]
    fn timer_headroom_applies_to_exact_and_overflowing_additions() {
        let started = Instant::now();
        let ordinary = Duration::from_nanos(123_456_789);
        assert_eq!(deadline_at_or_latest(started, ordinary), started + ordinary);
        let latest = deadline_at_or_latest(started, Duration::MAX);
        assert!(latest > started);
        let edge = latest.checked_add(TIMER_HEADROOM).expect("reserved timer margin");
        assert!(edge.checked_add(TIMER_HEADROOM).is_none());
        assert_eq!(deadline_at_or_latest(started, edge - started), latest);
        assert_eq!(deadline_at_or_latest(edge, Duration::ZERO), latest);
    }

    #[tokio::test]
    async fn saturated_timer_registers_before_cancellation() {
        let deadline = deadline_at_or_latest(Instant::now(), Duration::MAX);
        let timer = tokio::time::sleep_until(deadline.into());
        tokio::pin!(timer);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(timer.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {}
            () = &mut timer => panic!("registered timer must remain pending"),
        }
    }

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
