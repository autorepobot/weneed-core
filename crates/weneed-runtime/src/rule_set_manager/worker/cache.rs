// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Remote cache metadata and persisted safety baselines shared by cold and periodic loads.

use crate::config_driven_dns::state_store::{
    CachedRuleSetRecord, HmacKey, StateStore, default_rule_set_cache_path, read_safety_anchor,
    write_rule_set_cache,
};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use weneed_config_adapter::NativeRemoteGroupPlan;

#[derive(Clone)]
pub(super) struct OwnedCacheMeta {
    pub(super) digest: [u8; 32],
    pub(super) final_uri: String,
    pub(super) etag: Option<String>,
    pub(super) last_modified: Option<String>,
    pub(super) path_dns_digest: [u8; 32],
    pub(super) tls_auth_gen: Option<u64>,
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
        let msg = format!("warning: failed to persist default remote rule-set cache ({err})");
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
