// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-attempt traversal and recovery. Only the initial round-robin cursor is shared.

use super::NativeRequest;
use super::answers::normalize_addresses;
use crate::config_driven_dns::{FrontendCname, LookupFailure, LookupOutcome};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use weneed_config_adapter::{
    NativeDnsGroupPlan, NativeDnsGroupStrategy, NativeDnsPlan, NativeDnsResolverPath,
    NativeDnsSelection, is_ddr_query,
};

pub(super) struct GroupAttempt<'a> {
    plan: &'a NativeDnsGroupPlan,
    parent: NativeDnsResolverPath,
    request: NativeRequest,
    aliases: Vec<FrontendCname>,
    start: usize,
    tried: usize,
    all_cooling: bool,
    force_probe: bool,
}

impl<'a> GroupAttempt<'a> {
    pub(super) fn begin(
        positions: &Mutex<HashMap<usize, usize>>,
        idx: usize,
        plan: &'a NativeDnsGroupPlan,
        path: NativeDnsResolverPath,
        mut request: NativeRequest,
        aliases: Vec<FrontendCname>,
    ) -> Self {
        request.enter_group();
        let start = match plan.strategy() {
            NativeDnsGroupStrategy::Fallback | NativeDnsGroupStrategy::Fastest => 0,
            NativeDnsGroupStrategy::RoundRobin => {
                let mut positions = positions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let cursor = positions.entry(idx).or_default();
                let current = *cursor;
                if !plan.members().is_empty() {
                    *cursor = (current + 1) % plan.members().len();
                }
                current
            }
        };
        Self {
            plan,
            parent: path,
            request,
            aliases,
            start,
            tried: 0,
            all_cooling: true,
            force_probe: false,
        }
    }

    pub(super) fn plan(&self) -> &NativeDnsGroupPlan {
        self.plan
    }
    pub(super) fn parent(&self) -> NativeDnsResolverPath {
        self.parent
    }
    pub(super) fn request(&self) -> &NativeRequest {
        &self.request
    }
    pub(super) fn next(
        &mut self,
        dns: &NativeDnsPlan,
    ) -> Option<(NativeRequest, Option<NativeDnsSelection>)> {
        const MINIMUM_PAIR_BUDGET: Duration = Duration::from_millis(500);
        let members = self.plan.members();
        let now = Instant::now();
        let remaining = self.request.deadline.saturating_duration_since(now);
        let discovery = self.request.is_external_client_query
            && self
                .request
                .query_type
                .is_some_and(|kind| is_ddr_query(self.request.domain.as_str(), kind));
        let member = loop {
            if members.is_empty() || self.tried == members.len() || remaining.is_zero() {
                return None;
            }
            let &member = members.get((self.start + self.tried) % members.len())?;
            self.tried += 1;
            if !discovery || dns.supports_record_queries(member.index()) {
                break member;
            }
        };
        let selection = dns.select_group_member(self.parent, member)?;
        let NativeDnsSelection::Resolver(path) = selection else {
            return None;
        };
        let mut request = self.request.for_member(self.force_probe);
        if !self.plan.races()
            && self.tried < members.len()
            && !path.has_own_timeout()
            && remaining >= MINIMUM_PAIR_BUDGET
        {
            let reserve = Duration::from_secs(2).min(remaining / 2);
            request.deadline -= reserve;
        }
        Some((request, Some(selection)))
    }

    pub(super) fn merge(self, outcome: &mut LookupOutcome) {
        normalize_addresses(
            outcome,
            self.request.query,
            self.parent.policy().ip_strategy,
            self.aliases,
        );
    }

    pub(super) fn record_result(&mut self, outcome: &LookupOutcome) {
        self.all_cooling &= outcome.result == Err(LookupFailure::ResolverCooling);
    }

    pub(super) fn start_probe_round(&mut self) -> bool {
        if !self.all_cooling || self.force_probe || self.tried != self.plan.members().len() {
            return false;
        }
        self.force_probe = true;
        self.tried = 0;
        true
    }
}
pub(super) fn retry_group_member(outcome: &LookupOutcome) -> bool {
    outcome
        .metadata
        .records
        .as_ref()
        .is_some_and(|records| matches!(records.rcode, 1 | 2 | 5))
        || matches!(
            outcome.result,
            Err(LookupFailure::DeadlineExceeded
                | LookupFailure::Network
                | LookupFailure::ResolverCooling
                | LookupFailure::MalformedResponse
                | LookupFailure::BootstrapExhausted
                | LookupFailure::ResponseCode(1 | 2 | 5)
                | LookupFailure::EmptyFamilyIntersection)
        )
}
