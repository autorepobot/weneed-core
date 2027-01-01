// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep queue admission distinct from a possible carrier write. Dropping a
//! confirmed caller can withdraw its own queued proposal until the writer
//! takes it. A queue-only caller transfers that responsibility immediately.

use super::super::publication::Admission;
use super::ownership::Reservation;
use crate::udp_hooks::{UdpDispatchError, submission::Submission};
use std::sync::{Arc, Mutex};

struct Proposal {
    destination: Admission,
    mapping: Option<Reservation>,
}

#[derive(Default, Clone)]
pub(super) struct Waiting(Option<Arc<Mutex<Option<Proposal>>>>);

impl Waiting {
    fn take(&self) -> Option<Proposal> {
        let shared = self.0.as_ref()?;
        shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub(super) fn transferred(mut self) {
        self.0 = None;
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        drop(self.take());
    }
}

pub(super) struct Upload {
    waiting: Waiting,
    pub(super) data: Submission,
}

impl From<Submission> for Upload {
    fn from(data: Submission) -> Self {
        Self {
            waiting: Waiting::default(),
            data,
        }
    }
}

impl Upload {
    pub(super) fn withdraw_if_abandoned(&self) {
        if self.data.abandoned() {
            drop(self.waiting.take());
        }
    }

    pub(super) fn track(
        &mut self,
        destination: Admission,
        mapping: Option<Reservation>,
    ) -> Waiting {
        if destination.pending() || mapping.is_some() {
            let claim = Proposal {
                destination,
                mapping,
            };
            self.waiting = Waiting(Some(Arc::new(Mutex::new(Some(claim)))));
        }
        self.waiting.clone()
    }

    pub(super) fn start(&self) -> Option<Writing> {
        if self.data.abandoned() {
            return None;
        }
        if self.waiting.0.is_none() {
            Some(Writing(None))
        } else {
            self.waiting.take().map(|claim| Writing(Some(claim)))
        }
    }

    pub(super) fn complete(self, outcome: &Result<(), UdpDispatchError>) {
        // Preflight errors must release both reservations before waking a caller.
        drop(self.waiting);
        self.data.complete(outcome);
    }
}

/// After a writer starts, interruption does not prove the packet was unsent.
/// Only the carrier's explicit pre-write rejections permit withdrawal.
pub(super) struct Writing(Option<Proposal>);

impl Writing {
    pub(super) fn finish(mut self, outcome: &Result<(), UdpDispatchError>) {
        if outcome
            .as_ref()
            .is_err_and(UdpDispatchError::is_packet_rejection)
        {
            drop(self.0.take());
        }
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        if let Some(claim) = self.0.take() {
            if let Some(mapping) = claim.mapping {
                mapping.commit();
            }
            claim.destination.commit();
        }
    }
}
