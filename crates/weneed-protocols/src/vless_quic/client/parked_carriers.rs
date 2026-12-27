// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A multiplex carrier remains an open HTTP stream after the last child
//! releases its halves. Its stream and request slots still count against
//! capacity, but do not by themselves require network activity.

use super::{Activity, Parent, StreamReservation};
use std::io;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use weneed_h3_transport::h3::error::{ConnectionError, StreamError};

pub(super) struct Observation {
    pub(super) parked: Weak<AtomicBool>,
    pub(super) fixed: usize,
    pub(super) owner: Weak<Parent>,
}

impl crate::vless_raw_state::CarrierActivity for Observation {
    fn set_idle(&self, empty: bool) {
        if let Some(parent) = self.owner.upgrade() {
            // Releasing a reservation and changing its usage share a gate,
            // including when a packet upload chooses another parent.
            parent.activity.send_if_modified(|activity| {
                let Some(marker) = self.parked.upgrade() else {
                    return false;
                };
                if marker.swap(empty, Ordering::Relaxed) == empty {
                    return false;
                }
                activity.parked.transition(empty, self.fixed);
                true
            });
        }
    }

    fn idle_budget(&self) -> Option<Duration> {
        if !self.parked.upgrade()?.load(Ordering::Relaxed) {
            return None;
        }
        let parent = self.owner.upgrade()?;
        let (left, pto) = parent.conn.idle_close_window()?;
        Some(before_drain(left, pto, parent.conn.idle_timeout()?))
    }
}

fn before_drain(left: Duration, pto: Duration, window: Duration) -> Duration {
    // Leave room for request FINs and their replies before a silent peer
    // discards the connection. Never consume more than half its idle window.
    let reserve = pto.saturating_mul(3).min(window / 2);
    left.saturating_sub(reserve)
}

#[derive(Clone, Copy, Default)]
pub(super) struct Parked {
    streams: usize,
    requests: usize,
    witnessed: bool,
}

impl Parked {
    pub(super) fn busy(&mut self) {
        self.witnessed = false;
    }

    pub(super) fn transition(&mut self, empty: bool, requests: usize) {
        if empty {
            self.streams += 1;
            self.requests += requests;
        } else {
            self.busy();
            self.release(requests);
        }
    }

    pub(super) fn release(&mut self, requests: usize) {
        self.streams -= 1;
        self.requests -= requests;
    }
}

impl Activity {
    pub(super) fn only_empty_carriers(self) -> bool {
        self.streams == self.parked.streams
            && self.h3_requests == self.parked.requests
            && self.h3_posts == 0
    }

    fn timeout_expected(self) -> bool {
        self.parked.witnessed && self.only_empty_carriers()
    }
}

impl Parent {
    /// Peer-provided reason text, addresses and stream payloads are never
    /// part of the observation. Keep driver and connection causes separate.
    pub(super) fn observe_h3_failure(&self, driver: bool) {
        crate::h2_diag_observe::note_lifecycle_event("h3:driver_failed", || {
            use quinn::ConnectionError as Cause;
            let cause = match self.conn.close_reason() {
                Some(Cause::VersionMismatch) => "version".to_owned(),
                Some(Cause::TransportError(e)) => format!("transport-{:?}", e.code),
                Some(Cause::ConnectionClosed(e)) => format!("peer-{:?}", e.error_code),
                Some(Cause::ApplicationClosed(e)) => {
                    format!("application-{}", e.error_code.into_inner())
                }
                Some(Cause::Reset) => "reset".to_owned(),
                Some(Cause::TimedOut) => "timeout".to_owned(),
                Some(Cause::LocallyClosed) => "local".to_owned(),
                Some(Cause::CidsExhausted) => "cid".to_owned(),
                None => "open".to_owned(),
            };
            let state = *self.activity.borrow();
            format!(
                "{cause}/driver-{driver}/witness-{}/streams-{}-{}/requests-{}-{}/posts-{}",
                state.parked.witnessed,
                state.streams,
                state.parked.streams,
                state.h3_requests,
                state.parked.requests,
                state.h3_posts
            )
        });
    }

    pub(super) fn witness_idle(&self) {
        // Recheck under the admission gate. Dropping a stream *because* the
        // transport failed cannot retroactively turn that failure into idle.
        self.activity.send_if_modified(|current| {
            if current.only_empty_carriers() && self.conn.close_reason().is_none() {
                current.parked.witnessed = true;
            }
            false
        });
    }

    pub(super) fn idle_timeout_confirmed(&self) -> bool {
        self.native_xmux.is_some() && self.activity.borrow().timeout_expected()
    }
}

impl StreamReservation {
    /// This must be the reservation for the response that failed. An idle
    /// sibling on a different connection cannot vouch for this stream.
    pub(crate) fn response_failure(&self, error: io::Error) -> io::Error {
        if matches!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<StreamError>()),
            Some(StreamError::ConnectionError {
                0: ConnectionError::Timeout { .. },
                ..
            })
        ) && self
            .h3
            .as_ref()
            .is_some_and(super::native_h3_xmux::StreamSlots::is_parked)
            && self.parent.idle_timeout_confirmed()
            && matches!(
                self.parent.conn.close_reason(),
                Some(quinn::ConnectionError::TimedOut)
            )
        {
            crate::vless_raw_state::CarrierReuse::expired_while_idle(error)
        } else {
            error
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_reserves_probe_time_from_the_remaining_physical_budget() {
        let window = Duration::from_secs(6);
        let pto = Duration::from_millis(200);
        assert_eq!(
            before_drain(window, pto, window),
            Duration::from_millis(5400)
        );
        assert_eq!(before_drain(pto, pto, window), Duration::ZERO);
        assert_eq!(before_drain(window, Duration::MAX, window), window / 2);
        assert_eq!(before_drain(Duration::ZERO, pto, window), Duration::ZERO);
    }

    fn state() -> Activity {
        Activity {
            streams: 2,
            idle_until: std::time::Instant::now(),
            retired: false,
            admitted: 2,
            h3_requests: 3,
            h3_packet_writers: 0,
            h3_posts: 0,
            parked: Parked::default(),
        }
    }

    #[test]
    fn mixed_active_sibling_and_unconfirmed_post_never_count_as_idle() {
        let mut activity = state();
        activity.parked.transition(true, 1);
        assert!(!activity.only_empty_carriers());
        activity.parked.transition(true, 2);
        assert!(activity.only_empty_carriers());
        assert!(!activity.timeout_expected());
        activity.parked.witnessed = true;
        assert!(activity.timeout_expected());
        activity.parked.busy();
        activity.h3_posts = 1;
        activity.h3_requests += 1;
        assert!(!activity.only_empty_carriers());
        activity.h3_posts = 0;
        activity.h3_requests -= 1;
        assert!(!activity.timeout_expected());
        activity.parked.witnessed = true;
        activity.parked.transition(false, 2);
        assert!(!activity.timeout_expected());
        activity.streams -= 1;
        activity.h3_requests -= 2;
        assert!(activity.only_empty_carriers());
        assert!(!activity.timeout_expected());
        activity.parked.release(1);
        activity.h3_requests -= 1;
        activity.streams -= 1;
        assert!(activity.idle());
    }
}
