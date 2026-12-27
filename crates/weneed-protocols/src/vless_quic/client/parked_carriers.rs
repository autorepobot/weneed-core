// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A multiplex carrier remains an open HTTP stream after the last child
//! releases its halves. Its stream and request slots still count against
//! capacity, but do not by themselves require network activity.

use super::{Activity, Parent};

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

#[cfg(test)]
mod tests {
    use super::*;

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
