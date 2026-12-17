// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Parse each selected declaration once, then publish rule and IP-policy outcomes.

use super::{
    RuleSetManagerSnapshot, RuleSetRuntimeEvent, RuleSetStartupError, WorkerContext,
    check_tun_dns_encroachment, emit_event,
};
use crate::config_driven_dns::state_store::{sha256_bytes, write_safety_anchor};
use std::sync::Arc;
use weneed_config_adapter::{
    NativeRemoteDeclarationPlan, NativeRemoteGroupPlan, ParsedRuleSetPayload,
};
use weneed_routing_core::{IpSet, IpSetDiffSummary, MmdbDatabase};

#[derive(Clone, Copy)]
pub(super) struct CommitPayloadOpts<'a> {
    pub(super) cold_start: bool,
    pub(super) source: &'static str,
    pub(super) raw_cache_sha256: Option<&'a [u8; 32]>,
}

type ParsedGroupDeclarations<'a> = (
    Vec<(&'a NativeRemoteDeclarationPlan, ParsedRuleSetPayload)>,
    bool,
);

fn parse_group_declarations<'a>(
    ctx: &WorkerContext<'_>,
    group: &'a NativeRemoteGroupPlan,
    payload: &[u8],
    digest: [u8; 32],
    opts: CommitPayloadOpts<'_>,
    warnings: &mut Vec<String>,
) -> Result<ParsedGroupDeclarations<'a>, RuleSetStartupError> {
    let mut shared_mmdb: Option<Arc<MmdbDatabase>> = None;
    let mut parsed_decls = Vec::with_capacity(group.declarations.len());
    let mut parse_failed = false;

    for decl in &group.declarations {
        let record = ctx
            .records
            .get(&decl.tag)
            .ok_or(RuleSetStartupError::Runtime)?;
        if !opts.cold_start && record.current(digest) {
            record.unchanged();
            continue;
        }
        if decl.format.is_mmdb() && shared_mmdb.is_none() {
            let max_mmdb = group
                .declarations
                .iter()
                .filter(|d| d.format.is_mmdb())
                .map(|d| d.format.max_size_bytes())
                .max()
                .unwrap_or(64 * 1024 * 1024);
            if let Ok(db) = MmdbDatabase::from_bytes(payload, max_mmdb) {
                shared_mmdb = Some(Arc::new(db));
            }
        }
        match decl.format.parse_bytes(payload, shared_mmdb.as_ref()) {
            Ok(parsed) => {
                for w in &parsed.warnings {
                    let msg = format!("warning: ruleSet {}: {w}", decl.tag);
                    eprintln!("{msg}");
                    warnings.push(msg);
                }
                if parsed.is_empty {
                    let msg = format!("warning: remote ruleSet {} loaded empty set", decl.tag);
                    eprintln!("{msg}");
                    warnings.push(msg);
                }
                parsed_decls.push((decl, parsed));
            }
            Err(err) => {
                record.failed("invalidPayload", Some(digest));
                let retained_previous = decl.live.is_loaded();
                emit_event(
                    ctx.event_sink,
                    &RuleSetRuntimeEvent::ReloadFailed {
                        tag: decl.tag.clone(),
                        source: opts.source,
                        reason: Box::from("rule set payload is invalid"),
                        retained_previous,
                    },
                );
                if opts.cold_start && decl.referenced {
                    eprintln!("error: remote ruleSet {} parse failed: {err}", decl.tag);
                    return Err(RuleSetStartupError::ColdStartPayloadInvalid);
                }
                parse_failed = true;
                let msg = format!(
                    "warning: ruleSet {} reload parse failed ({err}); retaining previous version",
                    decl.tag
                );
                eprintln!("{msg}");
                warnings.push(msg);
            }
        }
    }
    Ok((parsed_decls, parse_failed))
}

fn reject_non_ip_remote_consumer(
    ctx: &WorkerContext<'_>,
    decl: &NativeRemoteDeclarationPlan,
    consumer: &weneed_routing_core::LiveIpSet,
    ref_id: &str,
    opts: CommitPayloadOpts<'_>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<(), RuleSetStartupError> {
    snapshot.safety_rejects += 1;
    let retained_previous = !(opts.cold_start && decl.referenced);
    emit_event(
        ctx.event_sink,
        &RuleSetRuntimeEvent::SafetySetRejected {
            tag: decl.tag.clone(),
            consumer: Box::from(ref_id),
            reason: Box::from("non-IP predicate rejected for safety consumer"),
            diff: IpSetDiffSummary::default(),
            previous_hash: consumer.snapshot().map(|s| s.canonical_hash()),
            candidate_hash: [0u8; 32],
            retained_previous,
        },
    );
    if opts.cold_start && decl.referenced {
        return Err(RuleSetStartupError::SafetyPolicyRejected);
    }
    let msg = format!(
        "high severity warning: remote ruleSet {} mixed non-IP predicate rejected for safety consumer {}; retaining previous set",
        decl.tag, ref_id
    );
    eprintln!("{msg}");
    warnings.push(msg);
    Ok(())
}

fn commit_remote_safety_consumers(
    ctx: &WorkerContext<'_>,
    decl: &NativeRemoteDeclarationPlan,
    parsed: &ParsedRuleSetPayload,
    opts: CommitPayloadOpts<'_>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<Vec<usize>, RuleSetStartupError> {
    let mut rejected = Vec::new();
    let mut materialized_ip_set: Option<Result<Arc<IpSet>, ()>> = None;
    for (index, consumer) in decl.safety_consumers.iter().enumerate() {
        let ref_id = consumer.ref_identity().unwrap_or("<static>");
        let candidate = materialized_ip_set.get_or_insert_with(|| {
            IpSet::from_condition(&parsed.condition)
                .map(Arc::new)
                .ok_or(())
        });
        let Ok(ip_set) = candidate else {
            reject_non_ip_remote_consumer(ctx, decl, consumer, ref_id, opts, snapshot, warnings)?;
            rejected.push(index);
            continue;
        };
        match consumer.try_commit_detailed(Arc::clone(ip_set)) {
            Ok(commit) => {
                if commit.diff.added_intervals > 0 || commit.diff.removed_intervals > 0 {
                    let diff = &commit.diff;
                    let msg = format!(
                        "warning: safety ruleSet {} consumer {} updated: {diff}",
                        decl.tag, ref_id
                    );
                    eprintln!("{msg}");
                    warnings.push(msg);
                    emit_event(
                        ctx.event_sink,
                        &RuleSetRuntimeEvent::SafetySetUpdated {
                            tag: decl.tag.clone(),
                            consumer: Box::from(ref_id),
                            interval_count: commit.interval_count,
                            diff: commit.diff.clone(),
                        },
                    );
                }
                if let (Some(store), Some(raw_sha)) = (ctx.state_store, opts.raw_cache_sha256)
                    && let Err(error) = write_safety_anchor(
                        ctx.hmac_key,
                        store.directory(),
                        ref_id,
                        ip_set,
                        raw_sha,
                    )
                {
                    let warning = format!(
                        "warning: failed to store rule set safety anchor ({:?})",
                        error.kind()
                    );
                    eprintln!("{warning}");
                    warnings.push(warning);
                }
            }
            Err(detail) => {
                rejected.push(index);
                snapshot.safety_rejects += 1;
                let retained_previous = !(opts.cold_start && decl.referenced);
                emit_event(
                    ctx.event_sink,
                    &RuleSetRuntimeEvent::SafetySetRejected {
                        tag: decl.tag.clone(),
                        consumer: Box::from(ref_id),
                        reason: Box::from(detail.reason.to_string()),
                        diff: detail.diff,
                        previous_hash: detail.previous_hash,
                        candidate_hash: detail.candidate_hash,
                        retained_previous,
                    },
                );
                if opts.cold_start && decl.referenced {
                    eprintln!(
                        "error: cold-start safety policy rejected for {} ({}): {}",
                        decl.tag, ref_id, detail.reason
                    );
                    return Err(RuleSetStartupError::SafetyPolicyRejected);
                }
                let msg = format!(
                    "high severity warning: remote ruleSet {} rejected for safety consumer {} ({}); atomically keeping previous version",
                    decl.tag, ref_id, detail.reason
                );
                eprintln!("{msg}");
                warnings.push(msg);
            }
        }
    }
    Ok(rejected)
}

pub(super) fn commit_group_payload(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    payload: &[u8],
    opts: CommitPayloadOpts<'_>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<(), RuleSetStartupError> {
    let digest = opts
        .raw_cache_sha256
        .copied()
        .unwrap_or_else(|| sha256_bytes(payload));
    let (parsed_decls, parse_failed) =
        parse_group_declarations(ctx, group, payload, digest, opts, warnings)?;
    if ctx.cancelled() {
        return Err(RuleSetStartupError::StartupChannelClosed);
    }

    for (decl, parsed) in parsed_decls {
        let record = ctx
            .records
            .get(&decl.tag)
            .ok_or(RuleSetStartupError::Runtime)?;
        let rejected =
            commit_remote_safety_consumers(ctx, decl, &parsed, opts, snapshot, warnings)?;
        // Each consumer can retain a different last accepted version.
        let version = decl.live.commit(parsed.condition);
        record.published(digest, version, &rejected);
        ctx.shared_route_env.recompute_dynamic_gates();
        check_tun_dns_encroachment(
            ctx.tun_dns_monitor,
            decl.tag.as_ref(),
            &decl.live,
            ctx.event_sink,
            snapshot,
            Some(warnings),
        );
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadCommitted {
                tag: decl.tag.clone(),
                source: opts.source,
            },
        );
    }

    if !opts.cold_start && parse_failed {
        return Err(RuleSetStartupError::ColdStartPayloadInvalid);
    }
    Ok(())
}
