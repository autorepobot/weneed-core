// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Idle protection is a property of a live connection, shared by every
//! pending or admitted logical flow. A pool reference alone owns no timer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Leave two more opportunities to elicit an ACK before the nominal
/// deadline. A peer cannot request more than three automatic probes per
/// second, even below the shortest configurable one-second idle timeout.
#[must_use]
pub fn automatic_interval(ceiling: Duration, idle: Option<Duration>) -> Duration {
    idle.map_or(ceiling, |limit| {
        (limit.max(Duration::from_secs(1)) / 3).min(ceiling)
    })
}

struct State {
    connection: quinn::Connection,
    ceiling: Duration,
    active: Mutex<usize>,
}

#[derive(Default)]
pub struct OnDemandKeepAlive(Option<Arc<State>>);

impl OnDemandKeepAlive {
    /// Leave an explicit transport setting untouched, including an explicit zero.
    #[must_use]
    pub fn new(connection: &quinn::Connection, automatic: Option<Duration>) -> Self {
        Self(
            automatic
                .filter(|interval| !interval.is_zero())
                .map(|ceiling| {
                    connection.set_keep_alive_interval(None);
                    Arc::new(State {
                        connection: connection.clone(),
                        ceiling,
                        active: Mutex::new(0),
                    })
                }),
        )
    }

    #[must_use]
    pub fn acquire(&self) -> ActivityLease {
        if let Some(state) = &self.0 {
            // Serialize the count transition and timer mutation. Otherwise
            // the last drop can disarm an already admitted replacement.
            let mut active = state
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *active == 0 {
                let interval = automatic_interval(state.ceiling, state.connection.idle_timeout());
                state.connection.set_keep_alive_interval(Some(interval));
            }
            // Each count owns an Arc, whose reference limit is below usize::MAX.
            *active += 1;
        }
        ActivityLease(self.0.clone())
    }
}

/// The last user disarms the connection's timer. Normal QUIC idle timeout
/// and protocol-specific pool retirement remain independent.
pub struct ActivityLease(Option<Arc<State>>);

impl Drop for ActivityLease {
    fn drop(&mut self) {
        if let Some(state) = &self.0 {
            let mut active = state
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active -= 1;
            if *active == 0 {
                state.connection.set_keep_alive_interval(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_intervals_are_bounded_by_the_local_cadence_and_real_peer_timeout() {
        let ceiling = Duration::from_secs(10);
        for (peer, expected) in [(1, 1), (2, 2), (4, 4), (6, 6), (30, 30), (120, 30)] {
            let interval = automatic_interval(ceiling, Some(Duration::from_secs(peer)));
            assert_eq!(interval, Duration::from_secs(expected) / 3);
        }
        assert_eq!(automatic_interval(ceiling, None), ceiling);
        assert_eq!(
            automatic_interval(ceiling, Some(Duration::from_millis(1))),
            Duration::from_secs(1) / 3
        );
        assert_eq!(
            automatic_interval(Duration::ZERO, Some(Duration::from_secs(10))),
            Duration::ZERO
        );
    }
}
