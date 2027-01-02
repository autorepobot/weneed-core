// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Count a rotation only after a probe sent on the newly committed path returns.
use std::net::SocketAddr;

#[derive(Debug)]
pub(super) struct Hops {
    active: SocketAddr,
    first_probe: Option<u32>,
    confirmed: usize,
}

impl Hops {
    pub(super) fn new(active: SocketAddr) -> Self {
        Self {
            active,
            first_probe: None,
            confirmed: 0,
        }
    }

    pub(super) fn before_probe(&mut self, active: SocketAddr, sequence: u32) {
        if self.active != active {
            self.active = active;
            self.first_probe = Some(sequence);
        }
    }

    pub(super) fn echoed(&mut self, sequence: u32) {
        if self.first_probe.is_some_and(|first| sequence >= first) {
            self.first_probe = None;
            self.confirmed += 1;
        }
    }

    pub(super) fn confirmed(&self) -> usize {
        self.confirmed
    }
}

// Quinn may defer CID retirement until packets on the previous path settle. Share the
// datagram drain deadline and return the last counters for the original assertions.
pub(super) async fn settled_stats(
    client: &crate::nowhere::quic::Client,
    deadline: tokio::time::Instant,
) -> quinn::ConnectionStats {
    let mut stats = client
        .active_connection_stats()
        .await
        .expect("pooled QUIC connection stats");
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while stats.frame_tx.retire_connection_id < 2 {
        let Ok(snapshot) = tokio::time::timeout_at(deadline, async {
            tick.tick().await;
            client.active_connection_stats().await
        })
        .await
        else {
            break;
        };
        stats = snapshot.expect("pooled QUIC connection during CID retirement");
    }
    stats
}

#[test]
fn rotations_need_distinct_post_commit_echoes_even_if_ports_are_reused() {
    let original = SocketAddr::from(([127, 0, 0, 1], 1234));
    let next = SocketAddr::from(([127, 0, 0, 1], 5678));
    let mut hops = Hops::new(original);
    hops.before_probe(original, 1);
    hops.echoed(1);
    hops.before_probe(next, 2);
    hops.echoed(1);
    assert_eq!(hops.confirmed(), 0);
    hops.before_probe(next, 3);
    hops.echoed(2);
    hops.echoed(3);
    assert_eq!(hops.confirmed(), 1);
    hops.before_probe(original, 4);
    hops.echoed(3);
    assert_eq!(hops.confirmed(), 1);
    hops.echoed(4);
    assert_eq!(hops.confirmed(), 2);
}
