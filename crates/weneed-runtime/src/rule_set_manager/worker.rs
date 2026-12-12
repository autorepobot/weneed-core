// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use weneed_config_adapter::{
    NativeLocalReloadPlan, NativeRemoteDeclarationPlan, NativeRemoteGroupPlan, ParsedRuleSetPayload,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{IpSet, IpSetDiffSummary, MmdbDatabase, SharedRouteEnv};

use crate::PlatformNetwork;
use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::config_driven_dns::state_store::{
    self, CacheReadOutcome, CachedRuleSetRecord, HmacKey, RuleSetKeyError, StateStore,
    default_rule_set_cache_path, read_rule_set_cache, read_safety_anchor, sha256_bytes,
    write_rule_set_cache, write_safety_anchor,
};
use crate::rule_set_fetcher::{
    CachedFetchMetadata, FetchError, FetchOutcome, PreparedDetour, fetch_group_with_tls_auth_gen,
    format_fetch_diagnostic,
};

use super::detour_backend::PreparedRuleSets;
use super::{
    RuleSetEventSink, RuleSetManagerSnapshot, RuleSetRuntimeEvent, RuleSetStartupError,
    TunExcludeDnsMonitor, check_tun_dns_encroachment, emit_event,
};

const LOCAL_POLL_INTERVAL: Duration = Duration::from_millis(500);

pub(crate) struct RuleSetManager {
    pub(super) stop: CancellationToken,
    pub(super) join: Option<JoinHandle<RuleSetManagerSnapshot>>,
    pub(super) state_store: Option<Arc<StateStore>>,
}

impl RuleSetManager {
    pub(crate) fn start(
        prepared: PreparedRuleSets,
        shared_state_store: Option<Arc<StateStore>>,
        parent_cancel: CancellationToken,
    ) -> Result<(Self, Vec<String>), RuleSetStartupError> {
        let state_store = match (shared_state_store, prepared.runtime.state.as_ref()) {
            (Some(existing), _) => Some(existing),
            (None, Some(state_plan)) => Some(
                state_store::open_or_reuse(state_plan).map_err(|err| match err {
                    crate::ConfiguredNetworkSpawnError::StateBusy => RuleSetStartupError::StateBusy,
                    crate::ConfiguredNetworkSpawnError::StateLock => RuleSetStartupError::StateLock,
                    _ => RuleSetStartupError::StateDirectory,
                })?,
            ),
            (None, None) => None,
        };
        let owned_state_store = state_store.clone();
        let hmac_key = match state_store.as_ref() {
            Some(store) => HmacKey::load_or_create(store.directory()).map_err(|err| match err {
                RuleSetKeyError::InsecurePermissions | RuleSetKeyError::Redirected => {
                    RuleSetStartupError::KeyPermissions
                }
                RuleSetKeyError::Io => RuleSetStartupError::StateDirectory,
            })?,
            None => HmacKey::ephemeral().map_err(|_| RuleSetStartupError::StateDirectory)?,
        };

        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let live_reload = prepared.live_reload.clone();
        let (startup_tx, startup_rx) = std_mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("weneed-ruleset-mgr".to_owned())
            .spawn(move || {
                let _live_scope = live_reload.as_ref().map(crate::live_reload::enter_prepare_scope);
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    let _ = startup_tx.send(Err(RuleSetStartupError::Runtime));
                    return RuleSetManagerSnapshot::default();
                };
                runtime.block_on(run_worker(
                    prepared,
                    state_store,
                    hmac_key,
                    worker_stop,
                    parent_cancel,
                    startup_tx,
                ))
            })
            .map_err(|_| RuleSetStartupError::WorkerThread)?;

        match startup_rx.recv() {
            Ok(Ok(warnings)) => Ok((
                Self {
                    stop,
                    join: Some(join),
                    state_store: owned_state_store,
                },
                warnings,
            )),
            Ok(Err(err)) => {
                stop.cancel();
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                stop.cancel();
                let _ = join.join();
                Err(RuleSetStartupError::StartupChannelClosed)
            }
        }
    }

    pub(crate) fn state_store(&self) -> Option<Arc<StateStore>> {
        self.state_store.clone()
    }

    pub(crate) fn cancel(&self) {
        self.stop.cancel();
    }

    pub(crate) fn finish(mut self) -> RuleSetManagerSnapshot {
        self.stop.cancel();
        self.state_store = None;
        if let Some(join) = self.join.take() {
            join.join().unwrap_or_default()
        } else {
            RuleSetManagerSnapshot::default()
        }
    }
}

impl Drop for RuleSetManager {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

pub(super) struct GroupRuntimeState {
    pub(super) group: NativeRemoteGroupPlan,
    pub(super) detour: Option<Arc<PreparedDetour>>,
    pub(super) cached_meta: Option<OwnedCacheMeta>,
    pub(super) next_refresh: Option<Instant>,
}

#[derive(Clone)]
pub(super) struct OwnedCacheMeta {
    pub(super) final_uri: String,
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
    pub(super) path_dns_digest: [u8; 32],
    pub(super) tls_auth_gen: Option<u64>,
}

pub(super) struct LocalWatchState {
    pub(super) plan: NativeLocalReloadPlan,
    pub(super) last_sha256: Option<[u8; 32]>,
    pub(super) last_len: u64,
    pub(super) last_modified: Option<SystemTime>,
}

struct WorkerContext<'a> {
    dns: Option<&'a ConfiguredDnsResolver>,
    platform: &'a PlatformNetwork,
    state_store: Option<&'a Arc<StateStore>>,
    hmac_key: &'a HmacKey,
    shared_route_env: &'a Arc<SharedRouteEnv>,
    tun_dns_monitor: &'a TunExcludeDnsMonitor,
    event_sink: Option<&'a dyn RuleSetEventSink>,
    tls_auth_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    stop: &'a CancellationToken,
}

impl WorkerContext<'_> {
    fn current_tls_auth_gen(&self) -> Option<u64> {
        self.tls_auth_gen
            .as_ref()
            .map(|g| g.load(std::sync::atomic::Ordering::Acquire))
    }
}

#[derive(Clone, Copy)]
struct CommitPayloadOpts<'a> {
    cold_start: bool,
    source: &'static str,
    raw_cache_sha256: Option<&'a [u8; 32]>,
}

fn build_local_watch_states(plans: &[NativeLocalReloadPlan]) -> Vec<LocalWatchState> {
    plans
        .iter()
        .cloned()
        .map(|plan| {
            let meta = fs::metadata(&plan.path).ok();
            let last_len = meta.as_ref().map_or(0, fs::Metadata::len);
            let last_modified = meta.and_then(|m| m.modified().ok());
            LocalWatchState {
                last_sha256: fs::read(&plan.path).ok().map(|b| sha256_bytes(&b)),
                plan,
                last_len,
                last_modified,
            }
        })
        .collect()
}

async fn run_worker_loop(
    ctx: &WorkerContext<'_>,
    parent_cancel: &CancellationToken,
    groups: &mut [GroupRuntimeState],
    locals: &mut [LocalWatchState],
    snapshot: &mut RuleSetManagerSnapshot,
) {
    loop {
        if ctx.stop.is_cancelled() || parent_cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        let next_remote = groups.iter().filter_map(|g| g.next_refresh).min();
        let next_tick = if locals.is_empty() {
            next_remote.unwrap_or(now + Duration::from_secs(3600))
        } else {
            let local_due = now + LOCAL_POLL_INTERVAL;
            next_remote.map_or(local_due, |r| r.min(local_due))
        };

        tokio::select! {
            biased;
            () = ctx.stop.cancelled() => break,
            () = parent_cancel.cancelled() => break,
            () = tokio::time::sleep_until(next_tick.into()) => {}
        }

        if ctx.stop.is_cancelled() || parent_cancel.is_cancelled() {
            break;
        }

        for local in locals.iter_mut() {
            poll_local_reload(ctx, local, snapshot);
        }

        let now = Instant::now();
        for g in groups.iter_mut() {
            if let Some(due) = g.next_refresh
                && now >= due
            {
                refresh_remote_group(ctx, g, snapshot).await;
                let interval = g
                    .group
                    .declarations
                    .iter()
                    .filter_map(|d| d.update_interval)
                    .min();
                g.next_refresh = interval.map(|dur| Instant::now() + dur);
            }
        }
    }
}

pub(super) async fn run_worker(
    prepared: PreparedRuleSets,
    state_store: Option<Arc<StateStore>>,
    hmac_key: HmacKey,
    stop: CancellationToken,
    parent_cancel: CancellationToken,
    startup_tx: std_mpsc::SyncSender<Result<Vec<String>, RuleSetStartupError>>,
) -> RuleSetManagerSnapshot {
    let mut snapshot = RuleSetManagerSnapshot::default();
    let mut startup_warnings = Vec::new();
    let dns = prepared
        .dns_slot
        .as_ref()
        .and_then(|slot| slot.get().cloned());
    let tls_auth_gen = prepared
        .live_reload
        .as_ref()
        .map(|reg| reg.tls_auth_gen_handle());
    let ctx = WorkerContext {
        dns: dns.as_ref(),
        platform: &prepared.platform,
        state_store: state_store.as_ref(),
        hmac_key: &hmac_key,
        shared_route_env: &prepared.runtime.shared_route_env,
        tun_dns_monitor: &prepared.tun_dns_monitor,
        event_sink: prepared.event_sink.as_deref(),
        tls_auth_gen,
        stop: &stop,
    };

    let mut groups = Vec::with_capacity(prepared.runtime.remote_groups.len());
    for group in &prepared.runtime.remote_groups {
        let detour = group
            .detour_outbound_index
            .and_then(|idx| prepared.detours.get(&idx).cloned());
        match cold_start_group(&ctx, group, detour.as_deref(), &mut snapshot, &mut startup_warnings)
            .await
        {
            Ok(state) => {
                groups.push(GroupRuntimeState {
                    group: group.clone(),
                    detour,
                    cached_meta: state.cached_meta,
                    next_refresh: state.next_refresh,
                });
            }
            Err(err) => {
                snapshot.warning_count += startup_warnings.len();
                let _ = startup_tx.send(Err(err));
                return snapshot;
            }
        }
    }

    let mut locals = build_local_watch_states(&prepared.runtime.local_reloads);

    snapshot.warning_count += startup_warnings.len();
    if startup_tx.send(Ok(startup_warnings)).is_err() {
        return snapshot;
    }

    run_worker_loop(&ctx, &parent_cancel, &mut groups, &mut locals, &mut snapshot).await;
    snapshot
}

pub(super) struct ColdGroupResult {
    pub(super) cached_meta: Option<OwnedCacheMeta>,
    pub(super) next_refresh: Option<Instant>,
}

fn try_cold_start_from_cache(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    min_interval: Option<Duration>,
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
                            final_uri: rec.final_uri,
                            etag: rec.etag,
                            last_modified: rec.last_modified,
                            path_dns_digest: rec.path_dns_digest,
                            tls_auth_gen: ctx.current_tls_auth_gen(),
                        }),
                        next_refresh: min_interval.map(|d| Instant::now() + d),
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
    min_interval: Option<Duration>,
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
                final_uri,
                etag,
                last_modified,
                path_dns_digest,
                tls_auth_gen,
            };
            persist_group_cache(group, ctx.state_store, ctx.hmac_key, &meta, &payload, warnings);
            Ok(ColdGroupResult {
                cached_meta: Some(meta),
                next_refresh: min_interval.map(|d| Instant::now() + d),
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

async fn cold_start_group(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    detour: Option<&PreparedDetour>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<ColdGroupResult, RuleSetStartupError> {
    let min_interval = group
        .declarations
        .iter()
        .filter_map(|d| d.update_interval)
        .min();

    // Priority 1: Valid HMAC disk cache.
    if let Some(hit) = try_cold_start_from_cache(ctx, group, min_interval, snapshot, warnings) {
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
            "warning: remote rule set {} loaded from initialPath fallback; background online refresh scheduled",
            group.canonical_url
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return Ok(ColdGroupResult {
            cached_meta: None,
            next_refresh: Some(Instant::now()),
        });
    }

    // L08-04: Never block cold-start if no declaration in the group is referenced.
    if !group.any_referenced {
        let msg = format!(
            "warning: unreferenced remote rule set {} left unloaded at cold start (L08-04)",
            group.canonical_url
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return Ok(ColdGroupResult {
            cached_meta: None,
            next_refresh: min_interval.map(|d| Instant::now() + d),
        });
    }

    // Priority 3: First online fetch.
    cold_start_online_fetch(ctx, group, detour, min_interval, snapshot, warnings).await
}

#[allow(
    clippy::too_many_lines,
    reason = "remote ruleSet refresh coordinates tlsAuthGen verification, compile safety checks, atomic swap, disk persistence, and backoff state"
)]
async fn refresh_remote_group(
    ctx: &WorkerContext<'_>,
    state: &mut GroupRuntimeState,
    snapshot: &mut RuleSetManagerSnapshot,
) {
    let cached_ref = state.cached_meta.as_ref().map(|m| CachedFetchMetadata {
        final_uri: &m.final_uri,
        etag: m.etag.as_deref(),
        last_modified: m.last_modified.as_deref(),
        path_dns_digest: m.path_dns_digest,
        tls_auth_gen: m.tls_auth_gen,
    });
    match fetch_group_with_tls_auth_gen(
        &state.group,
        state.detour.as_deref(),
        ctx.dns,
        ctx.platform,
        cached_ref,
        ctx.stop,
        ctx.tls_auth_gen.as_ref(),
    )
    .await
    {
        Ok(FetchOutcome::NotModified) => {
            if state.group.origin.https
                && state
                    .cached_meta
                    .as_ref()
                    .is_some_and(|m| m.tls_auth_gen != ctx.current_tls_auth_gen())
            {
                snapshot.reload_failures += 1;
                snapshot.warning_count += 1;
                return;
            }
            snapshot.reload_commits += 1;
        }
        Ok(FetchOutcome::Fetched {
            final_uri,
            etag,
            last_modified,
            path_dns_digest,
            tls_auth_gen,
            payload,
        }) => {
            if state.group.origin.https && ctx.current_tls_auth_gen() != tls_auth_gen {
                snapshot.reload_failures += 1;
                snapshot.warning_count += 1;
                let reason: Box<str> = Box::from(
                    "TLS authentication generation advanced before remote rule-set commit",
                );
                for decl in &state.group.declarations {
                    if decl.referenced {
                        emit_event(
                            ctx.event_sink,
                            &RuleSetRuntimeEvent::ReloadFailed {
                                tag: decl.tag.clone(),
                                source: "remote_refresh",
                                reason: reason.clone(),
                                retained_previous: true,
                            },
                        );
                    }
                }
                return;
            }
            let mut local_warnings = Vec::new();
            let raw_sha = sha256_bytes(&payload);
            let opts = CommitPayloadOpts {
                cold_start: false,
                source: "remote_refresh",
                raw_cache_sha256: Some(&raw_sha),
            };
            if commit_group_payload(
                ctx,
                &state.group,
                &payload,
                opts,
                snapshot,
                &mut local_warnings,
            )
            .is_ok()
            {
                let meta = OwnedCacheMeta {
                    final_uri,
                    etag,
                    last_modified,
                    path_dns_digest,
                    tls_auth_gen,
                };
                persist_group_cache(
                    &state.group,
                    ctx.state_store,
                    ctx.hmac_key,
                    &meta,
                    &payload,
                    &mut local_warnings,
                );
                state.cached_meta = Some(meta);
                snapshot.reload_commits += 1;
            } else {
                snapshot.reload_failures += 1;
            }
            snapshot.warning_count += local_warnings.len();
        }
        Err(err) => {
            snapshot.reload_failures += 1;
            snapshot.warning_count += 1;
            let diagnostic = format_fetch_diagnostic(&err, state.detour.as_deref(), false);
            let reason: Box<str> = Box::from(diagnostic.event_reason());
            for decl in &state.group.declarations {
                if decl.referenced {
                    emit_event(
                        ctx.event_sink,
                        &RuleSetRuntimeEvent::ReloadFailed {
                            tag: decl.tag.clone(),
                            source: "remote_refresh",
                            reason: reason.clone(),
                            retained_previous: true,
                        },
                    );
                }
            }
            if diagnostic.hints.is_empty() {
                eprintln!(
                    "warning: background refresh failed for {} ({}); retaining previous version",
                    state.group.canonical_url, diagnostic.summary
                );
            } else {
                let mut hint_block = String::new();
                for hint in &diagnostic.hints {
                    hint_block.push_str("\n  ");
                    hint_block.push_str(hint);
                }
                eprintln!(
                    "warning: background refresh failed for {} ({}); retaining previous version{hint_block}",
                    state.group.canonical_url, diagnostic.summary
                );
            }
        }
    }
}

pub(super) fn try_read_initial_seed(
    group: &NativeRemoteGroupPlan,
    warnings: &mut Vec<String>,
) -> Option<(Vec<u8>, bool)> {
    let first_path = group.initial_paths.first()?;
    let needs_seed = group
        .declarations
        .iter()
        .any(|d| d.referenced && d.initial_path.is_none());
    let max_bytes = group
        .declarations
        .iter()
        .map(|d| d.format.max_size_bytes())
        .max()
        .unwrap_or(64 * 1024 * 1024);
    let Ok(meta) = fs::metadata(first_path) else {
        let msg = format!(
            "warning: initialPath {} is missing or unreadable; falling back to online fetch",
            first_path.display()
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return None;
    };
    if !meta.is_file() || meta.len() > max_bytes {
        let msg = format!(
            "warning: initialPath {} is not a regular file within maxSizeBytes; falling back to online fetch",
            first_path.display()
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return None;
    }
    let mut bytes = Vec::new();
    let Ok(file) = fs::File::open(first_path) else {
        return None;
    };
    if file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > max_bytes
    {
        return None;
    }
    if needs_seed {
        let msg = format!(
            "warning: some declarations in {} omit initialPath; continuing to online fetch",
            group.canonical_url
        );
        eprintln!("{msg}");
        warnings.push(msg);
        return Some((bytes, false));
    }
    Some((bytes, true))
}

pub(super) fn resolve_group_cache_path(
    group: &NativeRemoteGroupPlan,
    state_store: Option<&Arc<StateStore>>,
) -> Option<PathBuf> {
    if let Some(path) = group.cache_paths.iter().flatten().next() {
        return Some(path.clone());
    }
    let store = state_store?;
    default_rule_set_cache_path(
        store.directory(),
        &group.canonical_url,
        &group.fetch_identity_bytes,
    )
    .ok()
}

pub(super) fn persist_group_cache(
    group: &NativeRemoteGroupPlan,
    state_store: Option<&Arc<StateStore>>,
    hmac_key: &HmacKey,
    meta: &OwnedCacheMeta,
    payload: &[u8],
    warnings: &mut Vec<String>,
) {
    let rec = CachedRuleSetRecord {
        final_uri: meta.final_uri.clone(),
        etag: meta.etag.clone(),
        last_modified: meta.last_modified.clone(),
        path_dns_digest: meta.path_dns_digest,
        payload: payload.to_vec(),
    };
    let mut written_any = false;
    for explicit in group.cache_paths.iter().flatten() {
        written_any = true;
        if let Err(err) = write_rule_set_cache(
            hmac_key,
            explicit,
            &group.canonical_url,
            &group.fetch_identity_bytes,
            &rec,
        ) {
            let msg = format!(
                "warning: failed to persist remote rule-set cache to {} ({err})",
                explicit.display()
            );
            eprintln!("{msg}");
            warnings.push(msg);
        }
    }
    if !written_any
        && let Some(store) = state_store
        && let Ok(default_path) = default_rule_set_cache_path(
            store.directory(),
            &group.canonical_url,
            &group.fetch_identity_bytes,
        )
        && let Err(err) = write_rule_set_cache(
            hmac_key,
            &default_path,
            &group.canonical_url,
            &group.fetch_identity_bytes,
            &rec,
        )
    {
        let msg = format!(
            "warning: failed to persist default remote rule-set cache ({err})"
        );
        eprintln!("{msg}");
        warnings.push(msg);
    }
}

pub(super) fn seed_persisted_baselines(
    group: &NativeRemoteGroupPlan,
    hmac_key: &HmacKey,
    state_dir: &Path,
    raw_cache_sha256: &[u8; 32],
) {
    for decl in &group.declarations {
        for consumer in &decl.safety_consumers {
            if let Some(ref_id) = consumer.ref_identity()
                && let Some(baseline) =
                    read_safety_anchor(hmac_key, state_dir, ref_id, raw_cache_sha256)
            {
                let hash = baseline.canonical_hash();
                consumer.seed_persisted_baseline(Arc::new(baseline), hash);
            }
        }
    }
}

type ParsedGroupDeclarations<'a> =
    (Vec<(&'a NativeRemoteDeclarationPlan, ParsedRuleSetPayload)>, bool);

fn parse_group_declarations<'a>(
    ctx: &WorkerContext<'_>,
    group: &'a NativeRemoteGroupPlan,
    payload: &[u8],
    opts: CommitPayloadOpts<'_>,
    warnings: &mut Vec<String>,
) -> Result<ParsedGroupDeclarations<'a>, RuleSetStartupError>
{
    let mut shared_mmdb: Option<Arc<MmdbDatabase>> = None;
    let mut parsed_decls = Vec::with_capacity(group.declarations.len());
    let mut parse_failed = false;

    for decl in &group.declarations {
        if !opts.cold_start && !decl.referenced {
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
                let retained_previous = !(opts.cold_start && decl.referenced);
                emit_event(
                    ctx.event_sink,
                    &RuleSetRuntimeEvent::ReloadFailed {
                        tag: decl.tag.clone(),
                        source: opts.source,
                        reason: Box::from(err.as_str()),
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
) -> Result<(), RuleSetStartupError> {
    let mut materialized_ip_set: Option<Result<Arc<IpSet>, ()>> = None;
    for consumer in &decl.safety_consumers {
        let ref_id = consumer.ref_identity().unwrap_or("<static>");
        let candidate = materialized_ip_set.get_or_insert_with(|| {
            IpSet::from_condition(&parsed.condition).map(Arc::new).ok_or(())
        });
        let Ok(ip_set) = candidate else {
            reject_non_ip_remote_consumer(ctx, decl, consumer, ref_id, opts, snapshot, warnings)?;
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
                if let (Some(store), Some(raw_sha)) = (ctx.state_store, opts.raw_cache_sha256) {
                    let _ = write_safety_anchor(
                        ctx.hmac_key,
                        store.directory(),
                        ref_id,
                        ip_set,
                        raw_sha,
                    );
                }
            }
            Err(detail) => {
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
    Ok(())
}

fn commit_group_payload(
    ctx: &WorkerContext<'_>,
    group: &NativeRemoteGroupPlan,
    payload: &[u8],
    opts: CommitPayloadOpts<'_>,
    snapshot: &mut RuleSetManagerSnapshot,
    warnings: &mut Vec<String>,
) -> Result<(), RuleSetStartupError> {
    let (parsed_decls, parse_failed) =
        parse_group_declarations(ctx, group, payload, opts, warnings)?;

    for (decl, parsed) in parsed_decls {
        // Commit each safety consumer independently first on cold-start or per-consumer on hot-reload.
        commit_remote_safety_consumers(ctx, decl, &parsed, opts, snapshot, warnings)?;

        // Routing / DNS `LiveRuleSet` updates cleanly even if one safety consumer rejected a subset rule.
        decl.live.commit(parsed.condition);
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

fn commit_local_safety_consumers(
    ctx: &WorkerContext<'_>,
    plan: &NativeLocalReloadPlan,
    parsed: &ParsedRuleSetPayload,
    snapshot: &mut RuleSetManagerSnapshot,
) -> bool {
    if plan.safety_consumers.is_empty() {
        return true;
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
                source: "local_auto_reload",
                reason: Box::from("introduced non-IP predicates required by safety consumer"),
                retained_previous: true,
            },
        );
        eprintln!(
            "high severity warning: local autoReload {} introduced non-IP predicates required by safety consumer; retaining previous version",
            plan.tag
        );
        return false;
    };
    for consumer in &plan.safety_consumers {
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
    true
}

fn read_changed_local_file(
    ctx: &WorkerContext<'_>,
    local: &mut LocalWatchState,
    snapshot: &mut RuleSetManagerSnapshot,
) -> Option<Vec<u8>> {
    let meta = fs::metadata(&local.plan.path).ok()?;
    let len = meta.len();
    let modified = meta.modified().ok();
    if len == local.last_len && modified == local.last_modified && local.last_sha256.is_some() {
        return None;
    }
    let max_bytes = local.plan.format.max_size_bytes();
    if !meta.is_file() || len > max_bytes {
        snapshot.reload_failures += 1;
        snapshot.warning_count += 1;
        local.last_len = len;
        local.last_modified = modified;
        emit_event(
            ctx.event_sink,
            &RuleSetRuntimeEvent::ReloadFailed {
                tag: local.plan.tag.clone(),
                source: "local_auto_reload",
                reason: Box::from("not a regular file within maxSizeBytes"),
                retained_previous: true,
            },
        );
        eprintln!(
            "warning: local autoReload {} skipped (not a regular file within maxSizeBytes); retaining previous version",
            local.plan.tag
        );
        return None;
    }
    let mut bytes = Vec::new();
    let file = fs::File::open(&local.plan.path).ok()?;
    if file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > max_bytes
    {
        return None;
    }
    let hash = sha256_bytes(&bytes);
    if local.last_sha256 == Some(hash) {
        local.last_len = len;
        local.last_modified = modified;
        return None;
    }
    local.last_len = len;
    local.last_modified = modified;
    local.last_sha256 = Some(hash);
    Some(bytes)
}

fn poll_local_reload(
    ctx: &WorkerContext<'_>,
    local: &mut LocalWatchState,
    snapshot: &mut RuleSetManagerSnapshot,
) {
    let Some(bytes) = read_changed_local_file(ctx, local, snapshot) else {
        return;
    };

    match local.plan.format.parse_bytes(&bytes, None) {
        Ok(parsed) => {
            if !commit_local_safety_consumers(ctx, &local.plan, &parsed, snapshot) {
                return;
            }
            local.plan.live.commit(parsed.condition);
            ctx.shared_route_env.recompute_dynamic_gates();
            check_tun_dns_encroachment(
                ctx.tun_dns_monitor,
                local.plan.tag.as_ref(),
                &local.plan.live,
                ctx.event_sink,
                snapshot,
                None,
            );
            emit_event(
                ctx.event_sink,
                &RuleSetRuntimeEvent::ReloadCommitted {
                    tag: local.plan.tag.clone(),
                    source: "local_auto_reload",
                },
            );
            snapshot.local_reloads += 1;
        }
        Err(err) => {
            snapshot.reload_failures += 1;
            snapshot.warning_count += 1;
            emit_event(
                ctx.event_sink,
                &RuleSetRuntimeEvent::ReloadFailed {
                    tag: local.plan.tag.clone(),
                    source: "local_auto_reload",
                    reason: Box::from(err.as_str()),
                    retained_previous: true,
                },
            );
            eprintln!(
                "warning: local autoReload {} failed parse ({err}); retaining previous version",
                local.plan.tag
            );
        }
    }
}
