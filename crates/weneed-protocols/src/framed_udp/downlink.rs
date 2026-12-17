// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A directional terminal ends upload. It does not cancel replies that
//! are still in flight. Silence after that point has a separate policy.

use std::time::Duration;
use tokio::time::Instant;

pub(super) struct Downlink {
    limit: Option<Duration>,
    ended_at: Option<Instant>,
}

impl Downlink {
    pub(super) const fn new(limit: Option<Duration>) -> Self {
        Self {
            limit,
            ended_at: None,
        }
    }

    pub(super) const fn upload_ended(&self) -> bool {
        self.ended_at.is_some()
    }

    pub(super) fn end_upload(&mut self, now: Instant) {
        self.ended_at = Some(now);
    }

    pub(super) fn deadline(&self, last_packet: Instant) -> Option<Instant> {
        self.ended_at?.max(last_packet).checked_add(self.limit?)
    }

    pub(super) fn next(&self, last_packet: Instant, idle: Option<Duration>) -> Option<Instant> {
        let udp = idle.and_then(|limit| last_packet.checked_add(limit));
        match (udp, self.deadline(last_packet)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_terminal_enables_the_short_timeout_and_replies_refresh_it() {
        let t = Instant::now();
        let at = |secs| t + Duration::from_secs(secs);
        let mut state = Downlink::new(Some(Duration::from_secs(10)));
        let idle = Some(Duration::from_secs(300));
        assert_eq!(state.next(t, idle), Some(at(300)));
        assert_eq!(state.next(t, None), None);
        state.end_upload(at(8));
        assert_eq!(state.next(t, idle), Some(at(18)));
        assert_eq!(state.next(t, Some(Duration::from_secs(9))), Some(at(9)));
        assert_eq!(state.next(at(15), idle), Some(at(25)));
        assert_eq!(state.next(at(16), None), Some(at(26)));
        let mut unlimited = Downlink::new(None);
        unlimited.end_upload(at(8));
        assert_eq!(unlimited.next(t, idle), Some(at(300)));
        assert_eq!(unlimited.next(t, None), None);
    }
}
