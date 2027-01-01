// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive the supervisor while other packets on the same target still own
//! provisional receipts. No task scheduling order is required here.
use super::*;
use crate::udp_hooks::{UdpIngressDecision, UdpIngressTable};
use crate::wireguard::endpoint_runtime::inbound::claims::{Claim, Claims};

struct Ledger {
    routes: UdpIngressTable,
    claims: Claims,
    plan: Plan,
}

impl Ledger {
    fn new() -> Self {
        Self {
            routes: UdpIngressTable::default(),
            claims: Claims::default(),
            plan: Plan {
                disposal: Disposal::NotOffered,
                opens: Arc::default(),
                closes: Arc::default(),
            },
        }
    }

    async fn select(&self, number: u8) -> UdpIngressDecision {
        self.routes
            .select(
                &self.plan,
                &request(target(number)),
                &CancellationToken::new(),
            )
            .await
            .expect("prepared route")
    }

    async fn first(&mut self, id: u64, number: u8) -> Claim {
        let selected = self.select(number).await;
        assert_eq!(selected.owner, None);
        let claim = self.claims.first(id, &selected);
        self.routes.accepted(selected, id);
        claim
    }

    fn join(&mut self, id: u64, mut selected: UdpIngressDecision) -> Claim {
        let (actual, claim) = self
            .claims
            .existing(&mut self.routes, &mut selected)
            .expect("room for another pending packet")
            .expect("compatible association");
        assert_eq!(actual, id);
        self.routes.accepted(selected, actual);
        claim
    }
}

fn sent(mut claim: Claim) {
    claim.started();
    claim.finish(&Ok(()));
}

fn refused(mut claim: Claim) {
    claim.started();
    claim.finish(&Err(selected(selected(Error::MappingWithdrawn))));
}

#[tokio::test]
async fn reconsider_after_the_last_unsubmitted_sibling_releases_its_address() {
    for first in [true, false] {
        for drop_newer in [true, false] {
            let mut map = Ledger::new();
            let earlier = if first {
                map.first(1, 3).await
            } else {
                sent(map.first(1, 1).await);
                map.join(1, map.select(3).await)
            };
            let later = map.join(1, map.select(3).await);
            let (queued, refused_packet) = if drop_newer {
                (later, earlier)
            } else {
                (earlier, later)
            };
            drop(queued);
            map.claims.drain(&mut map.routes);
            assert!(map.routes.contains_binding(1, target(3)));
            let waiting = map.select(2).await;
            assert_eq!(waiting.owner, None, "a pending sibling owns the tuple");
            refused(refused_packet);
            // The worker finished after planning, before admission.
            sent(map.join(1, waiting));
            assert!(!map.routes.contains_binding(1, target(3)));
            assert!(map.routes.contains_binding(1, target(2)));
            assert_eq!(map.routes.contains_binding(1, target(1)), !first);
            assert_eq!(map.select(3).await.owner, None, "no stale query hit");
        }
    }
}

#[tokio::test]
async fn a_confirmed_or_interrupted_writer_survives_all_sibling_refusals() {
    for confirmed in [true, false] {
        for newer in [true, false] {
            let mut map = Ledger::new();
            let first = map.first(1, 3).await;
            let second = map.join(1, map.select(3).await);
            let (mut writing, abandoned) = if newer {
                (second, first)
            } else {
                (first, second)
            };
            writing.started();
            if confirmed {
                writing.finish(&Ok(()));
            } else {
                drop(writing);
            }
            refused(abandoned);
            refused(map.join(1, map.select(3).await));
            map.claims.drain(&mut map.routes);
            assert_eq!(map.select(2).await.owner, None);
            assert_eq!(map.select(3).await.owner, Some(1));
            sent(map.join(1, map.select(1).await));
            assert!(map.routes.contains_binding(1, target(1)));
        }
    }
}

#[tokio::test]
async fn late_feedback_cannot_retire_a_replacement_owner() {
    let mut map = Ledger::new();
    let delayed = map.first(1, 3).await;
    map.routes.retire(1);
    sent(map.first(2, 3).await);
    refused(delayed);
    map.claims.drain(&mut map.routes);
    assert!(map.routes.contains_binding(2, target(3)));
    assert_eq!(map.select(3).await.owner, Some(2));
    assert_eq!(map.select(2).await.owner, None);
}
