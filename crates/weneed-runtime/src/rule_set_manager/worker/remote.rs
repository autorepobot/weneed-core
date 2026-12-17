// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-source downloads with per-tag schedules, validators and publication.

use std::{sync::Arc, time::Instant};

use weneed_config_adapter::NativeRemoteGroupPlan;

use super::super::control::{Batch, Queue};
use super::cache::{OwnedCacheMeta, persist_group_cache};
use super::cold::ColdGroupResult;
use super::publish::{CommitPayloadOpts, commit_group_payload};
use super::{RuleSetManagerSnapshot, RuleSetRuntimeEvent, WorkerContext, emit_event};
use crate::config_driven_dns::state_store::sha256_bytes;
use crate::rule_set_fetcher::{
    CachedFetchMetadata, FetchOutcome, PreparedDetour, fetch_group_with_tls_auth_gen,
    format_fetch_diagnostic,
};

pub(super) struct Group {
    plan: NativeRemoteGroupPlan,
    detour: Option<Arc<PreparedDetour>>,
    cached: Option<OwnedCacheMeta>,
    deadlines: Vec<Option<Instant>>,
}

impl Group {
    pub(super) fn new(
        plan: &NativeRemoteGroupPlan,
        detour: Option<Arc<PreparedDetour>>,
        cold: ColdGroupResult,
        ctx: &WorkerContext<'_>,
    ) -> Self {
        let now = Instant::now();
        let deadlines = plan
            .declarations
            .iter()
            .map(|decl| {
                let interval = decl.update_interval.filter(|_| decl.referenced);
                let mode = if interval.is_some() {
                    "scheduled"
                } else if decl.update_interval.is_some() {
                    "unreferenced"
                } else {
                    "manual"
                };
                if let Some(record) = ctx.records.get(&decl.tag) {
                    record.mode(mode, None);
                }
                interval.and_then(|delay| {
                    if cold.refresh_seed {
                        Some(now)
                    } else {
                        now.checked_add(delay)
                    }
                })
            })
            .collect();
        Self {
            plan: plan.clone(),
            detour,
            cached: cold.cached_meta,
            deadlines,
        }
    }

    fn select(&self, index: usize, batch: &Batch, now: Instant) -> Option<NativeRemoteGroupPlan> {
        let selected = |i: usize| {
            self.deadlines[i].is_some_and(|t| t <= now)
                || batch.contains(index, &self.plan.declarations[i].tag)
        };
        if !(0..self.plan.declarations.len()).any(selected) {
            return None;
        }
        let mut work = self.plan.clone();
        let mut targets = work.declarations.into_vec();
        let mut position = 0;
        targets.retain(|_| {
            let include = selected(position);
            position += 1;
            include
        });
        work.timeout = targets.iter().map(|d| d.timeout).max()?;
        work.cache_paths = targets.iter().map(|d| d.cache_path.clone()).collect();
        work.declarations = targets.into_boxed_slice();
        Some(work)
    }

    fn reschedule(&mut self, now: Instant) {
        let complete = Instant::now();
        for (decl, due) in self.plan.declarations.iter().zip(&mut self.deadlines) {
            if due.is_some_and(|deadline| deadline <= now) {
                *due = decl.update_interval.and_then(|d| complete.checked_add(d));
            }
        }
    }

    // A shared validator only covers tags that already accepted those bytes.
    // One tag's HTTP 304 cannot establish that another tag is current.
    fn validator<'a>(
        &'a self,
        ctx: &WorkerContext<'_>,
        work: &NativeRemoteGroupPlan,
    ) -> Option<CachedFetchMetadata<'a>> {
        let meta = self.cached.as_ref()?;
        work.declarations
            .iter()
            .all(|decl| {
                ctx.records
                    .get(&decl.tag)
                    .is_some_and(|r| r.current(meta.digest))
            })
            .then_some(CachedFetchMetadata {
                final_uri: &meta.final_uri,
                etag: meta.etag.as_deref(),
                last_modified: meta.last_modified.as_deref(),
                path_dns_digest: meta.path_dns_digest,
                tls_auth_gen: meta.tls_auth_gen,
            })
    }

    async fn refresh(
        &mut self,
        ctx: &WorkerContext<'_>,
        work: &NativeRemoteGroupPlan,
        snapshot: &mut RuleSetManagerSnapshot,
    ) {
        let cached = self.validator(ctx, work);
        let conditional = cached.is_some();
        let result = fetch_group_with_tls_auth_gen(
            work,
            self.detour.as_deref(),
            ctx.dns,
            ctx.platform,
            cached,
            ctx.stop,
            ctx.tls_auth_gen.as_ref(),
        )
        .await;
        let _permit = ctx.updates.publish().await;
        if ctx.cancelled() {
            return;
        }
        match result {
            Ok(FetchOutcome::NotModified) => {
                if !conditional
                    || (work.origin.https
                        && self
                            .cached
                            .as_ref()
                            .is_some_and(|meta| meta.tls_auth_gen != ctx.current_tls_auth_gen()))
                {
                    failed(
                        ctx,
                        work,
                        snapshot,
                        "invalidValidator",
                        "invalid refresh validator",
                    );
                    return;
                }
                for decl in &work.declarations {
                    if let Some(record) = ctx.records.get(&decl.tag) {
                        record.unchanged();
                    }
                }
            }
            Ok(FetchOutcome::Fetched {
                final_uri,
                etag,
                last_modified,
                path_dns_digest,
                tls_auth_gen,
                payload,
            }) => {
                if work.origin.https && ctx.current_tls_auth_gen() != tls_auth_gen {
                    failed(
                        ctx,
                        work,
                        snapshot,
                        "trustChanged",
                        "TLS authentication generation advanced before remote rule-set commit",
                    );
                    return;
                }
                let meta = OwnedCacheMeta {
                    final_uri,
                    etag,
                    last_modified,
                    path_dns_digest,
                    tls_auth_gen,
                    digest: sha256_bytes(&payload),
                };
                let mut warnings = Vec::new();
                let opts = CommitPayloadOpts {
                    cold_start: false,
                    source: "remote_refresh",
                    raw_cache_sha256: Some(&meta.digest),
                };
                let before: Vec<_> = work.declarations.iter().map(|d| d.live.version()).collect();
                if commit_group_payload(ctx, work, &payload, opts, snapshot, &mut warnings).is_ok()
                {
                    // Keep the last shared startup cache unless this download
                    // was checked against every declaration sharing its key.
                    if work.declarations.len() == self.plan.declarations.len() {
                        persist_group_cache(
                            &self.plan,
                            ctx.state_store,
                            ctx.hmac_key,
                            &meta,
                            &payload,
                            &mut warnings,
                        );
                    }
                    self.cached = Some(meta);
                } else {
                    snapshot.reload_failures += 1;
                }
                if work
                    .declarations
                    .iter()
                    .zip(before)
                    .any(|(d, v)| d.live.version() != v)
                {
                    snapshot.reload_commits += 1;
                }
                snapshot.warning_count += warnings.len();
            }
            Err(error) => {
                let diagnostic = format_fetch_diagnostic(&error, self.detour.as_deref(), false);
                failed(
                    ctx,
                    work,
                    snapshot,
                    "fetchFailed",
                    &diagnostic.event_reason(),
                );
                eprintln!(
                    "warning: background rule-set refresh failed ({}), keeping previous version",
                    diagnostic.summary
                );
            }
        }
    }
}

fn failed(
    ctx: &WorkerContext<'_>,
    work: &NativeRemoteGroupPlan,
    snapshot: &mut RuleSetManagerSnapshot,
    reason: &'static str,
    message: &str,
) {
    snapshot.reload_failures += 1;
    snapshot.warning_count += 1;
    for decl in &work.declarations {
        if let Some(record) = ctx.records.get(&decl.tag) {
            record.failed(reason, None);
        }
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadFailed {
                tag: decl.tag.clone(),
                source: "remote_refresh",
                reason: message.into(),
                retained_previous: decl.live.is_loaded(),
            },
        );
    }
}

pub(super) async fn run(
    ctx: &WorkerContext<'_>,
    groups: &mut [Group],
    queue: &mut Queue,
    snapshot: &mut RuleSetManagerSnapshot,
) {
    if groups.is_empty() {
        return;
    }
    while !ctx.cancelled() {
        let next = groups
            .iter()
            .flat_map(|g| g.deadlines.iter().copied().flatten())
            .min();
        let first = tokio::select! {
            biased;
            request = queue.recv() => request,
            () = super::wait_due(next) => None,
        };
        let mut batch = Batch::take(first, queue);
        for (index, group) in groups.iter_mut().enumerate() {
            if ctx.cancelled() {
                return;
            }
            let now = Instant::now();
            if let Some(work) = group.select(index, &batch, now) {
                group.refresh(ctx, &work, snapshot).await;
                group.reschedule(now);
                if ctx.cancelled() {
                    return;
                }
                batch.finish(index, ctx.records);
            }
        }
    }
}
