// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A reusable H1 entry owns physical slots across successive admissions.
//! Only the request and flow allowances expire. A reservation remains
//! refundable until its last opening request has been submitted.

use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::{NativeXmuxPlan, NativeXmuxRange};
use weneed_xhttp::xhttp_client_request::sample_native_xmux;

pub(crate) struct Window {
    remaining_requests: Option<u32>,
    remaining_flows: Option<u32>,
    until: Option<Instant>,
    reserved: u32,
    committed: bool,
    identity: Arc<()>,
}

fn invalid_budget() -> VlessRawFailure {
    VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Internal)
}

pub(crate) fn sample(range: NativeXmuxRange) -> Result<Option<u32>, VlessRawFailure> {
    sample_native_xmux(range)
        .map(|value| (value != 0).then_some(value))
        .map_err(|_| invalid_budget())
}

pub(crate) fn expiry(now: Instant, plan: NativeXmuxPlan) -> Result<Option<Instant>, VlessRawFailure> {
    sample(plan.max_reusable_secs)?
        .map(|seconds| {
            now.checked_add(Duration::from_secs(u64::from(seconds)))
                .ok_or_else(invalid_budget)
        })
        .transpose()
}

impl Window {
    pub(crate) fn new(plan: NativeXmuxPlan, now: Instant, streaming: bool) -> Result<Self, VlessRawFailure> {
        Ok(Self {
            // Finite packet posts carry per-socket request budgets.
            remaining_requests: if streaming { sample(plan.max_requests)? } else { None },
            remaining_flows: sample(plan.max_reuse_times)?,
            until: expiry(now, plan)?,
            reserved: 0,
            committed: false,
            identity: Arc::new(()),
        })
    }

    pub(crate) fn accepts(&self, now: Instant, requests: u32) -> bool {
        self.remaining_flows != Some(0)
            && self.remaining_requests.is_none_or(|remaining| remaining >= requests)
            && self.until.is_none_or(|until| now < until)
    }

    pub(crate) fn used(&self) -> bool {
        self.committed
    }

    pub(crate) fn can_rotate(&self, now: Instant, requests: u32) -> bool {
        self.reserved == 0 && !self.accepts(now, requests)
    }

    pub(crate) fn identity(&self) -> &Arc<()> {
        &self.identity
    }

    pub(crate) fn reserve(&mut self, requests: u32) {
        // The caller holds the entry lock and has reserved a physical
        // connection or a flow, either of which bounds this count.
        self.reserved += 1;
        if let Some(remaining) = &mut self.remaining_requests {
            *remaining -= requests;
        }
        if let Some(remaining) = &mut self.remaining_flows {
            *remaining -= 1;
        }
    }

    pub(crate) fn settle(&mut self, submitted: bool, unused_requests: u32) {
        self.reserved -= 1;
        if let Some(remaining) = &mut self.remaining_requests {
            *remaining += unused_requests;
        }
        if submitted {
            self.committed = true;
        } else if let Some(remaining) = &mut self.remaining_flows {
            *remaining += 1;
        }
    }
}
