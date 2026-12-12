// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A final response bounds the remaining owned upload, without timing an
//! independently half-closed request or changing the shared HTTP/2 parent.
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind, VlessRawPhase,
};

#[derive(Clone)]
pub struct GrpcResponseDrainBudget(Arc<DrainState>);

struct DrainState {
    deadline: OnceLock<Instant>,
    started: Notify,
    facts: Arc<RawSessionFacts>,
}

impl GrpcResponseDrainBudget {
    pub const TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(facts: Arc<RawSessionFacts>) -> Self {
        Self(Arc::new(DrainState {
            deadline: OnceLock::new(),
            started: Notify::new(),
            facts,
        }))
    }

    pub fn begin(&self) {
        if self
            .0
            .deadline
            .set(Instant::now() + Self::TIMEOUT)
            .is_ok()
        {
            self.0.started.notify_waiters();
        }
    }

    pub async fn expired(&self) {
        loop {
            let started = self.0.started.notified();
            tokio::pin!(started);
            started.as_mut().enable();
            if let Some(deadline) = self.0.deadline.get() {
                tokio::time::sleep_until((*deadline).into()).await;
                return;
            }
            started.await;
        }
    }

    pub fn record_expired(&self) {
        self.0.facts.fail(VlessRawFailure::new(
            VlessRawPhase::Write,
            VlessRawFailureKind::Grpc(crate::GrpcFailureKind::ResponseDrainDeadline),
        ));
    }
}
