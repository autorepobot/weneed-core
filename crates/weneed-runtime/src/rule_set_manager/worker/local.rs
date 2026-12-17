// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A configured path owns one read schedule. Each rule selection on that
//! path owns its own validation, publication and management receipts.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use weneed_config_adapter::{NativeLocalReloadPlan, ParsedRuleSetPayload};
use weneed_routing_core::{IpSet, IpSetDiffSummary, MmdbDatabase};

use super::super::control::{Batch, Queue, Record};
use super::{
    RuleSetManagerSnapshot, RuleSetRuntimeEvent, RuleSetStartupError, WorkerContext,
    check_tun_dns_encroachment, emit_event,
};
use crate::config_driven_dns::state_store::sha256_bytes;
use crate::file_change::{Check, ReadFailure, Schedule, VerificationBudget};

struct Target {
    index: usize,
    plan: NativeLocalReloadPlan,
    record: Arc<Record>,
    failed_read: Option<ReadFailure>,
    invalid: Option<([u8; 32], &'static str)>,
}

struct Source {
    #[cfg(feature = "native-file-watch")]
    index: usize,
    path: PathBuf,
    targets: Vec<Target>,
    schedule: Option<Schedule>,
}

pub(super) struct LocalFiles {
    sources: Vec<Source>,
    budget: VerificationBudget,
    #[cfg(feature = "native-file-watch")]
    monitor: crate::file_change::native::Monitor,
}

impl LocalFiles {
    pub(super) fn new(
        plans: &[NativeLocalReloadPlan],
        ctx: &WorkerContext<'_>,
    ) -> Result<Self, RuleSetStartupError> {
        let mut names = BTreeMap::new();
        for (index, plan) in plans.iter().enumerate() {
            let record = ctx
                .records
                .get(&plan.tag)
                .ok_or(RuleSetStartupError::Runtime)?;
            record.mode(
                if plan.auto_reload {
                    "polling"
                } else {
                    "manual"
                },
                None,
            );
            names
                .entry(plan.path.clone())
                .or_insert_with(Vec::new)
                .push(Target {
                    index,
                    plan: plan.clone(),
                    record: Arc::clone(record),
                    failed_read: None,
                    invalid: None,
                });
        }
        let count = names.len();
        let sources: Vec<_> = names
            .into_iter()
            .enumerate()
            .map(|(index, (path, targets))| {
                let schedule = targets
                    .iter()
                    .any(|t| t.plan.auto_reload)
                    .then(|| Schedule::polling(index, count));
                Source {
                    #[cfg(feature = "native-file-watch")]
                    index,
                    path,
                    targets,
                    schedule,
                }
            })
            .collect();
        #[cfg(feature = "native-file-watch")]
        let monitor = crate::file_change::native::Monitor::start(
            sources
                .iter()
                .enumerate()
                .filter(|(_, source)| source.schedule.is_some())
                .map(|(id, source)| (id, source.path.clone())),
        );
        Ok(Self {
            #[cfg(feature = "native-file-watch")]
            monitor,
            sources,
            budget: VerificationBudget::default(),
        })
    }

    #[cfg(feature = "native-file-watch")]
    fn sync_modes(&mut self) {
        for (index, source) in self.sources.iter_mut().enumerate() {
            if let Some(schedule) = source.schedule.as_mut() {
                let degraded = self.monitor.degradation(index);
                schedule.use_events(degraded.is_none());
                let mode = if degraded.is_none() {
                    "events"
                } else {
                    "polling"
                };
                for target in source.targets.iter().filter(|t| t.plan.auto_reload) {
                    target.record.mode(mode, degraded);
                }
            }
        }
    }

    #[cfg(feature = "native-file-watch")]
    pub(super) async fn close(&mut self) -> usize {
        self.monitor.close().await
    }

    pub(super) async fn verify_startup(
        &mut self,
        ctx: &WorkerContext<'_>,
        snapshot: &mut RuleSetManagerSnapshot,
    ) {
        #[cfg(feature = "native-file-watch")]
        self.sync_modes();
        for source in &mut self.sources {
            if ctx.cancelled() {
                return;
            }
            if source.schedule.is_some() {
                source.check(
                    ctx,
                    snapshot,
                    &mut self.budget,
                    Some(Check::Requested),
                    None,
                ).await;
            }
        }
    }

    pub(super) async fn run(
        &mut self,
        ctx: &WorkerContext<'_>,
        queue: &mut Queue,
        snapshot: &mut RuleSetManagerSnapshot,
    ) {
        if self.sources.is_empty() {
            return;
        }
        while !ctx.cancelled() {
            let now = Instant::now();
            let next = self
                .sources
                .iter()
                .filter_map(|s| s.schedule.as_ref())
                .map(|s| s.due(self.budget, now))
                .min();
            let scheduled = async {
                tokio::select! {
                    request = queue.recv() => request,
                    () = super::wait_due(next) => None,
                }
            };
            #[cfg(not(feature = "native-file-watch"))]
            let first = scheduled.await;
            #[cfg(feature = "native-file-watch")]
            let (first, changes) = tokio::select! {
                request = scheduled => (request, crate::file_change::native::Changes::default()),
                hints = self.monitor.next() => (None, hints),
            };
            #[cfg(feature = "native-file-watch")]
            if changes.reconfigured {
                self.sync_modes();
            }
            let mut batch = Batch::take(first, queue);
            for source in &mut self.sources {
                if ctx.cancelled() {
                    return;
                }
                let due = source
                    .schedule
                    .as_ref()
                    .and_then(|s| s.next(self.budget, Instant::now()));
                #[cfg(feature = "native-file-watch")]
                let due = changes.check(source.index, due);
                let requested = source
                    .targets
                    .iter()
                    .any(|t| batch.contains(t.index, &t.plan.tag));
                if due.is_some() || requested {
                    source.check(ctx, snapshot, &mut self.budget, due, Some(&batch)).await;
                    #[cfg(feature = "native-file-watch")]
                    if due.is_some() {
                        self.monitor.reconcile(source.index, &changes);
                    }
                    if ctx.cancelled() {
                        return;
                    }
                    for target in &source.targets {
                        batch.finish(target.index, ctx.records);
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

impl Source {
    async fn check(
        &mut self,
        ctx: &WorkerContext<'_>,
        snapshot: &mut RuleSetManagerSnapshot,
        budget: &mut VerificationBudget,
        due: Option<Check>,
        batch: Option<&Batch>,
    ) {
        let manual =
            |t: &Target| batch.is_some_and(|requests| requests.contains(t.index, &t.plan.tag));
        let selected = |t: &Target| (due.is_some() && t.plan.auto_reload) || manual(t);
        let Some(limit) = self
            .targets
            .iter()
            .filter(|t| selected(t))
            .map(|t| t.plan.format.max_size_bytes())
            .max()
        else {
            return;
        };
        let reason = if self.targets.iter().any(manual) {
            Check::Requested
        } else if let Some(reason) = due {
            reason
        } else {
            return;
        };
        let mut manual_schedule = Schedule::polling(0, 1);
        let schedule = self.schedule.as_mut().unwrap_or(&mut manual_schedule);
        let bytes = match schedule.read(&self.path, limit, reason, due.is_some(), budget) {
            Ok(Some(data)) => data,
            Ok(None) => return,
            Err(error) => {
                for target in self.targets.iter_mut().filter(|t| selected(t)) {
                    target.read_failed(ctx, snapshot, error, manual(target));
                }
                return;
            }
        };
        let digest = sha256_bytes(&bytes);
        let mut shared_db = None;
        for target in self.targets.iter_mut().filter(|t| selected(t)) {
            if ctx.cancelled() {
                return;
            }
            let requested = manual(target);
            if bytes.len() as u64 > target.plan.format.max_size_bytes() {
                target.read_failed(ctx, snapshot, ReadFailure::Oversized, requested);
                continue;
            }
            target.failed_read = None;
            if target.record.current(digest) {
                target.invalid = None;
                target.record.unchanged();
                continue;
            }
            if !requested
                && let Some((previous, reason)) = target.invalid
                && previous == digest
            {
                target.record.failed(reason, Some(digest));
                continue;
            }
            if target.plan.format.is_mmdb() && shared_db.is_none() {
                shared_db = MmdbDatabase::from_bytes(&bytes, limit).ok().map(Arc::new);
            }
            let source = if requested {
                "local_manual"
            } else {
                "local_auto_reload"
            };
            let parsed = target.plan.format.parse_bytes(&bytes, shared_db.as_ref());
            // The resource can be read, hashed and parsed while this generation
            // is still serving. Only publication needs the handoff lease.
            let _permit = ctx.updates.publish().await;
            if ctx.cancelled() {
                return;
            }
            if let Ok(parsed) = parsed {
                target.publish(ctx, snapshot, digest, parsed, source);
            } else {
                target.invalid = Some((digest, "invalidPayload"));
                target.record.failed("invalidPayload", Some(digest));
                target.failed(ctx, snapshot, source, "rule set payload is invalid");
            }
        }
    }
}

impl Target {
    fn read_failed(
        &mut self,
        ctx: &WorkerContext<'_>,
        snapshot: &mut RuleSetManagerSnapshot,
        error: ReadFailure,
        manual: bool,
    ) {
        self.invalid = None;
        self.record.failed(error.code(), None);
        if self.failed_read != Some(error) || manual {
            self.failed_read = Some(error);
            self.failed(
                ctx,
                snapshot,
                if manual {
                    "local_manual"
                } else {
                    "local_auto_reload"
                },
                error.message(),
            );
        }
    }

    fn publish(
        &mut self,
        ctx: &WorkerContext<'_>,
        snapshot: &mut RuleSetManagerSnapshot,
        digest: [u8; 32],
        parsed: ParsedRuleSetPayload,
        source: &'static str,
    ) {
        if ctx.cancelled() {
            return;
        }
        let Some(rejected) =
            commit_local_safety_consumers(ctx, &self.plan, &parsed, snapshot, source)
        else {
            self.invalid = Some((digest, "invalidPolicyPayload"));
            self.record.failed("invalidPolicyPayload", Some(digest));
            return;
        };
        self.invalid = None;
        let version = self.plan.live.commit(parsed.condition);
        self.record.published(digest, version, &rejected);
        ctx.shared_route_env.recompute_dynamic_gates();
        check_tun_dns_encroachment(
            ctx.tun_dns_monitor,
            self.plan.tag.as_ref(),
            &self.plan.live,
            ctx.event_sink,
            snapshot,
            None,
        );
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadCommitted {
                tag: self.plan.tag.clone(),
                source,
            },
        );
        snapshot.local_reloads += 1;
    }

    fn failed(
        &self,
        ctx: &WorkerContext<'_>,
        snapshot: &mut RuleSetManagerSnapshot,
        source: &'static str,
        reason: &str,
    ) {
        snapshot.reload_failures += 1;
        snapshot.warning_count += 1;
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadFailed {
                tag: self.plan.tag.clone(),
                source,
                reason: Box::from(reason),
                retained_previous: true,
            },
        );
        eprintln!(
            "warning: local rule set {} refresh failed ({reason}), retaining previous version",
            self.plan.tag
        );
    }
}

fn commit_local_safety_consumers(
    ctx: &WorkerContext<'_>,
    plan: &NativeLocalReloadPlan,
    parsed: &ParsedRuleSetPayload,
    snapshot: &mut RuleSetManagerSnapshot,
    source: &'static str,
) -> Option<Vec<usize>> {
    let mut rejected = Vec::new();
    if plan.safety_consumers.is_empty() {
        return Some(rejected);
    }
    let Some(ip_set) = IpSet::from_condition(&parsed.condition).map(Arc::new) else {
        snapshot.reload_failures += 1;
        snapshot.safety_rejects += 1;
        snapshot.warning_count += 1;
        for consumer in &plan.safety_consumers {
            let ref_id = consumer.ref_identity().unwrap_or("<static>");
            emit_event(
                ctx.event_sink,
                &RuleSetRuntimeEvent::SafetySetRejected {
                    tag: plan.tag.clone(),
                    consumer: Box::from(ref_id),
                    reason: Box::from("non-IP predicate rejected for safety consumer"),
                    diff: IpSetDiffSummary::default(),
                    previous_hash: consumer.snapshot().map(|s| s.canonical_hash()),
                    candidate_hash: [0u8; 32],
                    retained_previous: true,
                },
            );
        }
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadFailed {
                tag: plan.tag.clone(),
                source,
                reason: Box::from("introduced non-IP predicates required by safety consumer"),
                retained_previous: true,
            },
        );
        eprintln!(
            "high severity warning: local rule set {} contains non-IP predicates required by safety consumer, retaining previous version",
            plan.tag
        );
        return None;
    };
    for (index, consumer) in plan.safety_consumers.iter().enumerate() {
        let ref_id = consumer.ref_identity().unwrap_or("<static>");
        match consumer.try_commit_detailed(Arc::clone(&ip_set)) {
            Ok(commit) => {
                if commit.diff.added_intervals > 0 || commit.diff.removed_intervals > 0 {
                    emit_event(
                        ctx.event_sink,
                        &RuleSetRuntimeEvent::SafetySetUpdated {
                            tag: plan.tag.clone(),
                            consumer: Box::from(ref_id),
                            interval_count: commit.interval_count,
                            diff: commit.diff,
                        },
                    );
                }
            }
            Err(detail) => {
                rejected.push(index);
                snapshot.safety_rejects += 1;
                snapshot.warning_count += 1;
                emit_event(
                    ctx.event_sink,
                    &RuleSetRuntimeEvent::SafetySetRejected {
                        tag: plan.tag.clone(),
                        consumer: Box::from(ref_id),
                        reason: Box::from(detail.reason.to_string()),
                        diff: detail.diff,
                        previous_hash: detail.previous_hash,
                        candidate_hash: detail.candidate_hash,
                        retained_previous: true,
                    },
                );
                eprintln!(
                    "warning: local autoReload {} rejected for consumer {} ({})",
                    plan.tag, ref_id, detail.reason
                );
            }
        }
    }
    Some(rejected)
}
