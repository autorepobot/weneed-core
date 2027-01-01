// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use tokio::task::{AbortHandle, JoinError, JoinSet};
use weneed_config_adapter::{
    NativeDnsPlan, NativeDnsQueryOptions, NativeDnsRule, NativeDnsRuleAction, NativeDnsSelection,
};
use weneed_routing_core::{DnsResponseMatch, Truth};

use super::executor::NativeExecutor;
use super::selection::{collect_neighbor, rule_target};
use super::{NativeRequest, PreparedNativeDns};
use crate::config_driven_dns::{BootstrapCacheAction, CacheAction, LookupFailure, LookupOutcome};

type TrustedPeerDescriptor = (Box<str>, Option<u32>, Option<u32>);
type TrustedPeerCheck = (Box<str>, Option<u32>, Option<u32>, u64);
type EvalRerunSpec = (usize, NativeDnsQueryOptions, bool);

enum DepState {
    Missing,
    Fresh,
    StaleRetry(usize, NativeDnsQueryOptions),
    StaleUnrecoverable,
}

struct Evaluation {
    outcome: LookupOutcome,
    rcode: u16,
    has_answer: bool,
    addresses: Vec<IpAddr>,
    unix_check: Option<TrustedPeerCheck>,
    rerun: Option<EvalRerunSpec>,
}

impl Evaluation {
    fn from_outcome(
        outcome: LookupOutcome,
        unix_check: Option<TrustedPeerCheck>,
        rerun: Option<EvalRerunSpec>,
    ) -> Option<Self> {
        let (rcode, has_answer, addresses) = match (&outcome.metadata.records, &outcome.result) {
            (Some(records), Ok(_)) => {
                let answers = &records.sections[0];
                let addresses = answers.iter().filter_map(|rr| {
                    match (rr.class, rr.kind) {
                        (1, 1) => <[u8; 4]>::try_from(rr.rdata.as_ref()).ok()
                            .map(|bytes| IpAddr::V4(Ipv4Addr::from(bytes))),
                        (1, 28) => <[u8; 16]>::try_from(rr.rdata.as_ref()).ok()
                            .map(|bytes| IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()),
                        _ => None,
                    }
                }).collect();
                (records.rcode, !answers.is_empty(), addresses)
            }
            (_, Ok(addresses)) => (0, !addresses.is_empty(), addresses.clone()),
            (_, Err(LookupFailure::ResponseCode(rcode))) => (u16::from(*rcode), false, Vec::new()),
            (_, Err(LookupFailure::EmptyResponse)) => (0, false, Vec::new()),
            _ => return None,
        };
        Some(Self {
            outcome,
            rcode,
            has_answer,
            addresses,
            unix_check,
            rerun,
        })
    }

    fn facts(&self) -> DnsResponseMatch<'_> {
        DnsResponseMatch {
            rcode: self.rcode,
            has_answer: self.has_answer,
            addresses: &self.addresses,
            sections: self.outcome.metadata.records.as_ref().map(|records| {
                records.sections.each_ref().map(Vec::as_slice)
            }),
        }
    }
}

#[derive(Debug, Default)]
pub(in crate::config_driven_dns) struct EvaluationTasks(Vec<AbortHandle>);

impl Drop for EvaluationTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

#[derive(Clone, Copy)]
struct RacingRule<'a> {
    rule: &'a NativeDnsRule,
    options: NativeDnsQueryOptions,
}

enum Terminal<'a> {
    Rule(RacingRule<'a>),
    Final(NativeDnsSelection),
    SpeculativeRoute(NativeDnsSelection),
}

type EvalJobOutput = (
    usize,
    LookupOutcome,
    Option<TrustedPeerCheck>,
    Option<EvalRerunSpec>,
);

#[derive(Default)]
struct EvaluationJobs<'a> {
    jobs: JoinSet<EvalJobOutput>,
    active: HashMap<usize, AbortHandle>,
    finished: HashMap<usize, Option<Evaluation>>,
    races: Vec<RacingRule<'a>>,
    speculative: EvaluationTasks,
    nested: Vec<Arc<EvaluationTasks>>,
    cache_actions: Vec<CacheAction>,
    bootstrap_actions: Vec<BootstrapCacheAction>,
}

impl<'a> EvaluationJobs<'a> {
    fn start(
        &mut self,
        id: usize,
        unix_check: Option<TrustedPeerCheck>,
        rerun: Option<EvalRerunSpec>,
        query: impl Future<Output = LookupOutcome> + Send + 'static,
    ) {
        let task = self
            .jobs
            .spawn(async move { (id, query.await, unix_check, rerun) });
        self.active.insert(id, task);
    }

    fn collect(&mut self, result: Result<EvalJobOutput, JoinError>) -> Result<(), LookupFailure> {
        let (id, mut outcome, unix_check, rerun) = result.map_err(|error| join_failure(&error))?;
        self.active.remove(&id);
        self.cache_actions.append(&mut outcome.cache_actions);
        self.bootstrap_actions.append(&mut outcome.bootstrap_actions);
        self.nested.append(&mut outcome.metadata.evaluations);
        self.finished
            .insert(id, Evaluation::from_outcome(outcome, unix_check, rerun));
        Ok(())
    }

    fn drain_ready(&mut self) -> Result<(), LookupFailure> {
        while let Some(result) = self.jobs.try_join_next() {
            self.collect(result)?;
        }
        Ok(())
    }

    async fn wait(&mut self, request: &NativeRequest) -> Result<(), LookupFailure> {
        let mut cancellation = request.cancellation.clone();
        let joined = tokio::select! {
            biased;
            _ = cancellation.changed() => return Err(LookupFailure::Cancelled),
            () = tokio::time::sleep_until(request.deadline.into()) => return Err(LookupFailure::DeadlineExceeded),
            next = self.jobs.join_next() => next.ok_or(LookupFailure::Network)?,
        };
        self.collect(joined)
    }

    fn ready_race(
        &mut self,
        request: &NativeRequest,
        prepared: &PreparedNativeDns,
    ) -> Option<RacingRule<'a>> {
        let mut winner = None;
        let (active, finished) = (&self.active, &self.finished);
        self.races.retain(|candidate| {
            let rule = candidate.rule;
            let Some(response) = rule.response else {
                return false;
            };
            if active.contains_key(&response) {
                return true;
            }
            if rule_truth(rule, request, prepared, finished) != Truth::True {
                return false;
            }
            if let NativeDnsRuleAction::Respond(result) = rule.action
                && active.contains_key(&result)
            {
                return true;
            }
            winner.get_or_insert(*candidate);
            true
        });
        winner
    }

    fn finish(mut self, mut outcome: LookupOutcome) -> LookupOutcome {
        self.jobs.detach_all();
        self.speculative.0.extend(self.active.drain().map(|(_, task)| task));
        if !self.speculative.0.is_empty() {
            self.nested.push(Arc::new(std::mem::take(&mut self.speculative)));
        }
        outcome.metadata.evaluations.append(&mut self.nested);
        outcome.cache_actions.splice(0..0, self.cache_actions);
        outcome.bootstrap_actions.splice(0..0, self.bootstrap_actions);
        outcome
    }
}

fn join_failure(error: &JoinError) -> LookupFailure {
    if error.is_cancelled() { LookupFailure::Cancelled } else { LookupFailure::Network }
}

fn is_ineligible_fake_ip_route(
    plan: &NativeDnsPlan,
    resolver: usize,
    request: &NativeRequest,
) -> bool {
    matches!(
        plan.resolver(resolver),
        weneed_config_adapter::NativeDnsResolverKind::FakeIp(_)
    ) && (!request.is_external_client_query
        || request.query_class() != 1
        || !matches!(request.query_type, None | Some(1 | 28)))
}

fn rule_truth(
    rule: &NativeDnsRule,
    request: &NativeRequest,
    prepared: &PreparedNativeDns,
    finished: &HashMap<usize, Option<Evaluation>>,
) -> Truth {
    let Some(when) = rule.when.as_ref() else { return Truth::True };
    let preferred = when
        .uses_dns_preferred_by()
        .then(|| prepared.preferred_resolvers(&request.domain));
    let response = rule.response
        .and_then(|id| finished.get(&id))
        .and_then(Option::as_ref)
        .map(Evaluation::facts);
    let neighbor = collect_neighbor(request.ingress.as_ref(), prepared.plan.shared_route_env());
    let mut target = rule_target(
        &request.domain,
        request.ingress.as_ref(),
        request.query_type,
        prepared.plan.should_collect_process(),
        request.sniff_protocol,
        request.host_view.as_deref(),
        neighbor.as_ref(),
    )
    .with_dns_response(response);
    if let Some(preferred) = preferred.as_deref() {
        target = target.with_preferred_resolvers(preferred);
    }
    when.evaluate(&target)
}

impl NativeExecutor {
    pub(super) async fn run_dns_program(self: &Arc<Self>, mut request: NativeRequest) -> LookupOutcome {
        if let Err(reason) = request.observe_host(&self.prepared().plan).await {
            return LookupOutcome::failure(reason);
        }
        let mut jobs = EvaluationJobs::default();
        request.capture_response();
        let terminal = match self.choose_rule(&request, &mut jobs).await {
            Ok(terminal) => terminal,
            Err(failure) => return LookupOutcome::failure(failure),
        };
        let outcome = match terminal {
            Terminal::Rule(candidate) => self.execute_rule(request, candidate, &mut jobs).await,
            Terminal::Final(selection) => Arc::clone(self).execute(request, Some(selection)).await,
            Terminal::SpeculativeRoute(selection) => {
                match self.speculative_route(request, selection, &mut jobs).await {
                    Ok(outcome) => outcome,
                    Err(failure) => return LookupOutcome::failure(failure),
                }
            }
        };
        jobs.finish(outcome)
    }

    fn trusted_peer_descriptor(&self, resolver: usize) -> Option<TrustedPeerDescriptor> {
        let plan = &self.prepared().plan;
        let kind = plan.resolver(resolver);
        if let Some((uid, gid, _)) = kind.trusted_peer()
            && let Some(path) = kind.server().and_then(|s| s.unix_path())
        {
            return Some((Box::from(path), uid, gid));
        }
        #[cfg(test)]
        if let Some(key) = self
            .view()
            .local_ingress
            .test_trusted_key_for_tag(plan.resolver_tag(resolver))
        {
            return Some((key, None, None));
        }
        None
    }

    fn capture_trusted_peer_check(&self, resolver: usize) -> Option<TrustedPeerCheck> {
        let (path, uid, gid) = self.trusted_peer_descriptor(resolver)?;
        let peer_gen = self
            .view()
            .local_ingress
            .recheck_unix_trusted_peer(&path, uid, gid)
            .unwrap_or_else(|_| self.view().local_ingress.unix_peer_generation(&path));
        Some((path, uid, gid, peer_gen))
    }

    fn capture_trusted_peer_check_strict(
        &self,
        resolver: usize,
    ) -> Result<Option<TrustedPeerCheck>, ()> {
        let Some((path, uid, gid)) = self.trusted_peer_descriptor(resolver) else {
            return Ok(None);
        };
        let peer_gen = self
            .view()
            .local_ingress
            .recheck_unix_trusted_peer(&path, uid, gid)
            .map_err(|_| ())?;
        Ok(Some((path, uid, gid, peer_gen)))
    }

    /// Ensures `dep_id` is present and backed by a fresh `trustedPeer` generation.
    ///
    /// If the peer generation is stale, re-evaluates the dependency once within the remaining
    /// request deadline (keeping sibling races and barrier intact). If refresh fails, exceeds the
    /// deadline, or the peer remains invalid, `jobs.finished[dep_id]` is invalidated to `None`
    /// and `Ok(false)` is returned so callers can recompute `rule_truth` and fall back to
    /// remaining candidates instead of prematurely returning `SERVFAIL`.
    async fn refresh_dependency_if_stale(
        self: &Arc<Self>,
        request: &NativeRequest,
        jobs: &mut EvaluationJobs<'_>,
        dep_id: usize,
    ) -> Result<bool, LookupFailure> {
        let plan = &self.prepared().plan;
        let state = match jobs.finished.get(&dep_id) {
            None | Some(None) => DepState::Missing,
            Some(Some(eval)) => match eval.unix_check.as_ref() {
                None => DepState::Fresh,
                Some((path, uid, gid, captured_gen)) => {
                    if self
                        .view()
                        .local_ingress
                        .recheck_unix_trusted_peer(path, *uid, *gid)
                        == Ok(*captured_gen)
                    {
                        DepState::Fresh
                    } else {
                        match eval.rerun {
                            Some((resolver_idx, merged_opts, false))
                                if Instant::now() < request.deadline =>
                            {
                                DepState::StaleRetry(resolver_idx, merged_opts)
                            }
                            _ => DepState::StaleUnrecoverable,
                        }
                    }
                }
            },
        };
        match state {
            DepState::Missing => Ok(false),
            DepState::Fresh => Ok(true),
            DepState::StaleUnrecoverable => {
                jobs.finished.insert(dep_id, None);
                Ok(false)
            }
            DepState::StaleRetry(resolver_idx, merged_opts) => {
                let Ok(unix_check) = self.capture_trusted_peer_check_strict(resolver_idx) else {
                    jobs.finished.insert(dep_id, None);
                    return Ok(false);
                };
                let mut rerun_req = request.clone();
                rerun_req.force_refresh = true;
                rerun_req.disable_cache = true;
                let selection = plan.select_resolver(Some(resolver_idx), merged_opts);
                let mut outcome = Arc::clone(self).execute(rerun_req, Some(selection)).await;
                jobs.cache_actions.append(&mut outcome.cache_actions);
                jobs.bootstrap_actions.append(&mut outcome.bootstrap_actions);
                jobs.nested.append(&mut outcome.metadata.evaluations);
                if let Some((ref path, uid, gid, expected_gen)) = unix_check
                    && self
                        .view()
                        .local_ingress
                        .recheck_unix_trusted_peer(path, uid, gid)
                        != Ok(expected_gen)
                {
                    jobs.finished.insert(dep_id, None);
                    return Ok(false);
                }
                let refreshed = Evaluation::from_outcome(
                    outcome,
                    unix_check,
                    Some((resolver_idx, merged_opts, true)),
                );
                let valid = refreshed.is_some();
                jobs.finished.insert(dep_id, refreshed);
                Ok(valid)
            }
        }
    }

    /// Confirms the highest-priority ready racing candidate in `jobs.races`.
    ///
    /// Refreshes any stale `trustedPeer` supporting `when` dependency, recomputes `rule_truth`,
    /// and releases the candidate (continuing to remaining ready siblings / subsequent rules /
    /// fallback) if recomputed truth is no longer `TRUE` or if the `when` refresh failed. Only
    /// returns `Err(ResponseCode(2))` (`SERVFAIL`) when `when` is confirmed `TRUE` and the
    /// committed `Respond(result_id)` leaf itself is missing or fails refresh.
    async fn confirm_ready_race<'a>(
        self: &Arc<Self>,
        request: &NativeRequest,
        prepared: &PreparedNativeDns,
        jobs: &mut EvaluationJobs<'a>,
    ) -> Result<Option<RacingRule<'a>>, LookupFailure> {
        let no_responses = HashMap::new();
        while let Some(winner) = jobs.ready_race(request, prepared) {
            let request_only = rule_truth(winner.rule, request, prepared, &no_responses);
            if request_only != Truth::True
                && let Some(dep_id) = winner.rule.response
            {
                let _ = self.refresh_dependency_if_stale(request, jobs, dep_id).await?;
                if rule_truth(winner.rule, request, prepared, &jobs.finished) != Truth::True {
                    continue;
                }
            }
            if let NativeDnsRuleAction::Respond(result_id) = winner.rule.action
                && !self.refresh_dependency_if_stale(request, jobs, result_id).await?
            {
                return Err(LookupFailure::ResponseCode(2));
            }
            return Ok(Some(winner));
        }
        Ok(None)
    }

    async fn choose_rule<'a>(
        self: &'a Arc<Self>, request: &NativeRequest, jobs: &mut EvaluationJobs<'a>,
    ) -> Result<Terminal<'a>, LookupFailure> {
        let plan = &self.prepared().plan;
        let mut options = request.options;
        let simple = request.record.as_ref().is_none_or(|record| !record.non_simple);
        let no_responses = HashMap::new();
        let prepared = self.prepared();
        for rule in plan.rules() {
            let request_only = rule_truth(rule, request, prepared, &no_responses);
            loop {
                self.admit_rule_step(request)?;
                jobs.drain_ready()?;
                if let Some(winner) = self.confirm_ready_race(request, prepared, jobs).await? {
                    return Ok(Terminal::Rule(winner));
                }
                if request_only == Truth::False {
                    break;
                }
                if rule.race {
                    if let NativeDnsRuleAction::Route(resolver, _) = rule.action
                        && is_ineligible_fake_ip_route(plan, resolver, request)
                    {
                        break;
                    }
                    let Some(id) = rule.response else {
                        break;
                    };
                    if jobs.active.contains_key(&id) || jobs.finished.contains_key(&id) {
                        jobs.races.push(RacingRule { rule, options });
                        break;
                    }
                }
                let needs_response = request_only != Truth::True
                    && rule.response.is_some_and(|id| jobs.active.contains_key(&id));
                if needs_response {
                    jobs.wait(request).await?;
                    continue;
                }
                if request_only != Truth::True
                    && let Some(dep_id) = rule.response
                {
                    let _ = self.refresh_dependency_if_stale(request, jobs, dep_id).await?;
                }
                if rule_truth(rule, request, prepared, &jobs.finished) != Truth::True {
                    break;
                }
                let speculative = rule.speculative && simple && !jobs.races.is_empty();
                if !speculative && !jobs.active.is_empty() {
                    jobs.wait(request).await?;
                    continue;
                }
                match rule.action {
                    NativeDnsRuleAction::SetOptions(next) => options = options.apply(next),
                    NativeDnsRuleAction::Evaluate { resolver, options: next, result } => {
                        let merged_opts = options.apply(next);
                        let unix_check = self.capture_trusted_peer_check(resolver);
                        let selection = plan.select_resolver(Some(resolver), merged_opts);
                        jobs.start(
                            result,
                            unix_check,
                            Some((resolver, merged_opts, false)),
                            Arc::clone(self).execute(request.clone(), Some(selection)),
                        );
                    }
                    NativeDnsRuleAction::Route(resolver, _)
                        if is_ineligible_fake_ip_route(plan, resolver, request) =>
                    {
                        break;
                    }
                    NativeDnsRuleAction::Route(resolver, next) if speculative => {
                        let selection = plan.select_resolver(Some(resolver), options.apply(next));
                        return Ok(Terminal::SpeculativeRoute(selection));
                    }
                    NativeDnsRuleAction::Respond(result_id) => {
                        if !self.refresh_dependency_if_stale(request, jobs, result_id).await? {
                            return Err(LookupFailure::ResponseCode(2));
                        }
                        return Ok(Terminal::Rule(RacingRule { rule, options }));
                    }
                    _ => return Ok(Terminal::Rule(RacingRule { rule, options })),
                }
                break;
            }
        }
        loop {
            self.admit_rule_step(request)?;
            jobs.drain_ready()?;
            if let Some(winner) = self.confirm_ready_race(request, prepared, jobs).await? {
                return Ok(Terminal::Rule(winner));
            }
            if jobs.active.is_empty() {
                return Ok(Terminal::Final(plan.select_final(options)));
            }
            jobs.wait(request).await?;
        }
    }

    async fn execute_rule(
        self: &Arc<Self>, request: NativeRequest, candidate: RacingRule<'_>, jobs: &mut EvaluationJobs<'_>,
    ) -> LookupOutcome {
        let plan = &self.prepared().plan;
        let selection = match candidate.rule.action {
            NativeDnsRuleAction::Respond(result) => {
                return jobs.finished.remove(&result).flatten().map_or_else(
                    || LookupOutcome::failure(LookupFailure::ResponseCode(2)),
                    |evaluation| evaluation.outcome,
                );
            }
            NativeDnsRuleAction::Route(resolver, next) => plan.select_resolver(Some(resolver), candidate.options.apply(next)),
            NativeDnsRuleAction::Reject(code) => NativeDnsSelection::Reject(code),
            NativeDnsRuleAction::Drop => NativeDnsSelection::Drop,
            NativeDnsRuleAction::Predefined(index) => plan.select_predefined(index, candidate.options),
            NativeDnsRuleAction::Evaluate { .. } | NativeDnsRuleAction::SetOptions(_) => {
                return LookupOutcome::failure(LookupFailure::PolicyDiscarded);
            }
        };
        Arc::clone(self).execute(request, Some(selection)).await
    }

    async fn speculative_route(
        self: &Arc<Self>, request: NativeRequest, selection: NativeDnsSelection, jobs: &mut EvaluationJobs<'_>,
    ) -> Result<LookupOutcome, LookupFailure> {
        self.admit_rule_step(&request)?;
        let pending = tokio::spawn(Arc::clone(self).execute(request.clone(), Some(selection)));
        jobs.speculative.0.push(pending.abort_handle());
        let prepared = self.prepared();
        loop {
            self.admit_rule_step(&request)?;
            jobs.drain_ready()?;
            if let Some(winner) = self.confirm_ready_race(&request, prepared, jobs).await? {
                return Ok(self.execute_rule(request, winner, jobs).await);
            }
            if jobs.races.is_empty() {
                return pending.await.map_err(|error| join_failure(&error));
            }
            jobs.wait(&request).await?;
        }
    }

    fn admit_rule_step(&self, request: &NativeRequest) -> Result<(), LookupFailure> {
        if *request.cancellation.borrow() {
            return Err(LookupFailure::Cancelled);
        }
        if self.view().resolver_scope.is_some_and(|scope| {
            self.view().platform.network_authority().publish_resolution(scope, ()).is_err()
        }) {
            return Err(LookupFailure::NetworkScope);
        }
        if Instant::now() >= request.deadline {
            return Err(LookupFailure::DeadlineExceeded);
        }
        Ok(())
    }
}
