// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve cached, seeded and first-online payloads before publishing readiness.

use super::cache::{
    OwnedCacheMeta, persist_group_cache, resolve_group_cache_path, seed_persisted_baselines,
    try_read_initial_seed,
};
use super::publish::{CommitPayloadOpts, commit_group_payload};
use super::{
    RuleSetManagerSnapshot, RuleSetRuntimeEvent, RuleSetStartupError, WorkerContext, emit_event,
};
use crate::config_driven_dns::state_store::{CacheReadOutcome, read_rule_set_cache, sha256_bytes};
use crate::rule_set_fetcher::{
    FetchError, FetchOutcome, PreparedDetour, fetch_group_with_tls_auth_gen,
    format_fetch_diagnostic,
};
use weneed_config_adapter::NativeRemoteGroupPlan;

pub(super) struct ColdGroupResult {
    pub(super) cached_meta: Option<OwnedCacheMeta>,
    pub(super) refresh_seed: bool,
}

fn try_cold_start_from_cache(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Option<ColdGroupResult> {
    let cache_path = resolve_group_cache_path(group, ctx.state_store)?;
    let max_bytes = group
        .declarations
        .iter()
        .map(|d| d.format.max_size_bytes())
        .max()
        .unwrap_or(64 * 1024 * 1024);
    match read_rule_set_cache(
        ctx.hmac_key,
        &cache_path,
        &group.canonical_url,
        &group.fetch_identity_bytes,
        max_bytes,
    ) {
        CacheReadOutcome::Hit(rec) => {
            let raw_sha = sha256_bytes(&rec.payload);
            if let Some(store) = ctx.state_store {
                seed_persisted_baselines(group, ctx.hmac_key, store.directory(), &raw_sha);
            }
            let opts = CommitPayloadOpts {
                cold_start: true,
                source: "remote_cold",
                raw_cache_sha256: Some(&raw_sha),
            };
            match commit_group_payload(ctx, group, &rec.payload, opts, snapshot, warnings) {
                Ok(()) => {
                    snapshot.cold_cache_hits += 1;
                    Some(ColdGroupResult {
                        cached_meta: Some(OwnedCacheMeta {
                            digest: raw_sha,
                            final_uri: rec.final_uri,
                            etag: rec.etag,
                            last_modified: rec.last_modified,
                            path_dns_digest: rec.path_dns_digest,
                            tls_auth_gen: ctx.current_tls_auth_gen(),
                        }),
                        refresh_seed: false,
                    })
                }
                Err(err) => {
                    let msg = format!(
                        "warning: cached remote rule set {} failed cold-start validation ({err}); trying initialPath/online fetch",
                        group.canonical_url
                    );
                    eprintln!("{msg}");
                    warnings.push(msg);
                    None
                }
            }
        }
        CacheReadOutcome::CorruptOrTampered => {
            let msg = format!(
                "warning: remote rule set cache for {} failed HMAC verification or was corrupted; discarding",
                group.canonical_url
            );
            eprintln!("{msg}");
            warnings.push(msg);
            None
        }
        CacheReadOutcome::Miss => None,
    }
}

async fn cold_start_online_fetch(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<ColdGroupResult, RuleSetStartupError> {
    let fetch_res = fetch_group_with_tls_auth_gen(
        group,
        detour,
        ctx.dns,
        ctx.platform,
        None,
        ctx.stop,
        ctx.tls_auth_gen.as_ref(),
    )
    .await;
    match fetch_res {
        Ok(FetchOutcome::Fetched {
            final_uri,
            etag,
            last_modified,
            path_dns_digest,
            tls_auth_gen,
            payload,
        }) => {
            if group.origin.https && ctx.current_tls_auth_gen() != tls_auth_gen {
                eprintln!(
                    "error: cold-start fetch rejected for {}: TLS authentication generation advanced before commit",
                    group.canonical_url
                );
                return Err(RuleSetStartupError::ColdStartFetchFailed);
            }
            snapshot.cold_fetches += 1;
            let raw_sha = sha256_bytes(&payload);
            let opts = CommitPayloadOpts {
                cold_start: true,
                source: "remote_cold",
                raw_cache_sha256: Some(&raw_sha),
            };
            commit_group_payload(ctx, group, &payload, opts, snapshot, warnings)?;
            let meta = OwnedCacheMeta {
                digest: raw_sha,
                final_uri,
                etag,
                last_modified,
                path_dns_digest,
                tls_auth_gen,
            };
            persist_group_cache(
                group,
                ctx.state_store,
                ctx.hmac_key,
                &meta,
                &payload,
                warnings,
            );
            Ok(ColdGroupResult {
                cached_meta: Some(meta),
                refresh_seed: false,
            })
        }
        Ok(FetchOutcome::NotModified) => Err(RuleSetStartupError::ColdStartFetchFailed),
        Err(err) => {
            let diagnostic = format_fetch_diagnostic(&err, detour, true);
            eprintln!(
                "error: cold-start fetch failed for {}: {}",
                group.canonical_url,
                diagnostic.format_multiline()
            );
            let reason: Box<str> = Box::from(diagnostic.event_reason());
            for decl in &group.declarations {
                if decl.referenced {
                    emit_event(
                        ctx.event_sink,
                        &RuleSetRuntimeEvent::ReloadFailed {
                            tag: decl.tag.clone(),
                            source: "remote_cold",
                            reason: reason.clone(),
                            retained_previous: false,
                        },
                    );
                }
            }
            let mapped = match err {
                FetchError::ResponseTooLarge => RuleSetStartupError::ColdStartPayloadInvalid,
                _ => RuleSetStartupError::ColdStartFetchFailed,
            };
            Err(mapped)
        }
    }
}

pub(super) async fn cold_start_group(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<ColdGroupResult, RuleSetStartupError> {
    // Priority 1: Valid HMAC disk cache.
    if let Some(hit) = try_cold_start_from_cache(ctx, group, snapshot, warnings) {
        return Ok(hit);
    }

    // Priority 2: initialPath offline fallback when all referenced declarations have a valid seed.
    let seed_opts = CommitPayloadOpts {
        cold_start: true,
        source: "remote_cold",
        raw_cache_sha256: None,
    };
    if let Some((payload, seed_ok)) = try_read_initial_seed(group, warnings)
        && seed_ok
        && commit_group_payload(ctx, group, &payload, seed_opts, snapshot, warnings).is_ok()
    {
        snapshot.cold_initial_fallbacks += 1;
        let msg = format!(
            "warning: remote rule set {} loaded from initialPath fallback",
            group.canonical_url
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return Ok(ColdGroupResult {
            cached_meta: None,
            refresh_seed: true,
        });
    }

    // Skip cold-start blocking when no declaration in the group is referenced.
    if !group.any_referenced {
        let msg = format!(
            "warning: unreferenced remote rule set {} left unloaded at cold start",
            group.canonical_url
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return Ok(ColdGroupResult {
            cached_meta: None,
            refresh_seed: false,
        });
    }

    // Priority 3: First online fetch.
    cold_start_online_fetch(ctx, group, detour, snapshot, warnings).await
}
