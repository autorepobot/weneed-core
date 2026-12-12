// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unconditional TUIC v5 inbound user credential store and live account runtime.
//!
//! Tracks decoded 16-byte UUIDs + raw UTF-8 passwords (`TLS_ExportKeyingMaterial`), enforces
//! constant-time UUID & token checks, `L04-03` redacted `accountId` views (`tuic:<12hex>`),
//! UUID-vs-name namespace isolation, and immediate revocation on disable/expiry/delete/kick.

use std::sync::{Arc, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, NativeAccountControl,
    NativeConnectionPolicyPlan, NativeTuicInboundPlan, NativeTuicInboundUser, TuicLiveUserInput,
    format_canonical_tuic_uuid, tuic_account_id, validate_tuic_live_name,
    validate_tuic_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use crate::ntp_sync::{NtpClock, system_now_unix_ms};
#[cfg(feature = "transport-tuic")]
use crate::tuic::protocol::{ct_eq_32, derive_ekm_token};

#[must_use]
pub fn ct_eq_16(lhs: &[u8; 16], rhs: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

const MAX_TUIC_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live TUIC v5 inbound account (`L04-03`: never exposes UUID/password).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuicUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Secret-revealing lookup outcome: `(redacted_view, canonical_uuid, password)`.
pub type TuicSecretLookup = (TuicUserView, Zeroizing<Box<str>>, Zeroizing<Box<str>>);

/// Outcome of patching a TUIC live user: `(updated_view, optional_revoked_account_id, warnings)`.
pub type TuicPatchOutcome = (TuicUserView, Option<Box<str>>, Vec<String>);

/// Error returned when mutating one TUIC live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TuicPatchError {
    NotFound,
    Validation(String),
}

/// Authenticated TUIC v5 user handle bound to a revocable per-account cancellation token.
#[derive(Clone, Debug)]
pub struct TuicAuthenticatedUser {
    pub uuid: [u8; 16],
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub account_cancel: CancellationToken,
}

/// Outcome of verifying `Authenticate(0x00)` on a TUIC v5 inbound connection.
#[derive(Debug)]
pub enum TuicAuthOutcome {
    Authenticated(TuicAuthenticatedUser),
    RejectedAccount,
    InvalidCredential,
}

#[derive(Clone)]
struct TuicLiveUserEntry {
    uuid: [u8; 16],
    password: Zeroizing<Box<str>>,
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl TuicLiveUserEntry {
    fn from_plan_user(user: &NativeTuicInboundUser) -> Self {
        Self {
            uuid: user.uuid(),
            password: Zeroizing::new(user.password().into()),
            account_id: user.account_id().into(),
            name: user.name().into(),
            control: user.control().clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> TuicUserView {
        TuicUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

struct TuicUsersState {
    entries: Vec<TuicLiveUserEntry>,
}

struct TuicInboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    users: RwLock<TuicUsersState>,
}

/// Thread-safe shared TUIC v5 inbound user store supporting live CRUD and immediate session revocation.
#[derive(Clone)]
pub struct TuicInboundRuntime {
    inner: Arc<TuicInboundRuntimeInner>,
}

impl std::fmt::Debug for TuicInboundRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TuicInboundRuntime")
            .field("total_users", &self.total_user_count())
            .finish_non_exhaustive()
    }
}

impl TuicInboundRuntime {
    /// Builds an empty TUIC inbound user runtime.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(TuicInboundRuntimeInner {
                clock: None,
                users: RwLock::new(TuicUsersState {
                    entries: Vec::new(),
                }),
            }),
        }
    }

    /// Builds a runtime pre-populated with validated static configuration users.
    #[must_use]
    pub fn from_plan(plan: &NativeTuicInboundPlan) -> Self {
        let entries = plan
            .users()
            .iter()
            .map(TuicLiveUserEntry::from_plan_user)
            .collect();
        Self {
            inner: Arc::new(TuicInboundRuntimeInner {
                clock: None,
                users: RwLock::new(TuicUsersState { entries }),
            }),
        }
    }

    /// Attaches an NTP-aware clock for accurate `notBefore` / `expiresAt` validation.
    #[must_use]
    pub fn with_clock(self, clock: Arc<NtpClock>) -> Self {
        let cloned_entries = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .clone();
        Self {
            inner: Arc::new(TuicInboundRuntimeInner {
                clock: Some(clock),
                users: RwLock::new(TuicUsersState {
                    entries: cloned_entries,
                }),
            }),
        }
    }

    fn now_ms(&self) -> i64 {
        self.inner
            .clock
            .as_deref()
            .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
    }

    /// Verifies `Authenticate(0x00)` `(uuid, token)` against TLS EKM for the active connection.
    #[cfg(feature = "transport-tuic")]
    #[must_use]
    pub fn verify_connection_auth(
        &self,
        conn: &quinn::Connection,
        uuid: &[u8; 16],
        presented_token: &[u8; 32],
    ) -> TuicAuthOutcome {
        let now_ms = self.now_ms();
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.is_empty() {
            return TuicAuthOutcome::InvalidCredential;
        }
        // Scan all entries without early exit on UUID match, then verify EKM in constant time.
        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in state.entries.iter().enumerate() {
            if ct_eq_16(&entry.uuid, uuid) && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        let Some(entry) = matched_idx.and_then(|idx| state.entries.get(idx)) else {
            return TuicAuthOutcome::InvalidCredential;
        };
        let Ok(expected_token) = derive_ekm_token(conn, &entry.uuid, entry.password.as_bytes())
        else {
            return TuicAuthOutcome::InvalidCredential;
        };
        if !ct_eq_32(&expected_token, presented_token) {
            return TuicAuthOutcome::InvalidCredential;
        }
        if !entry.control.is_active_at(now_ms) {
            return TuicAuthOutcome::RejectedAccount;
        }
        TuicAuthOutcome::Authenticated(TuicAuthenticatedUser {
            uuid: entry.uuid,
            account_id: entry.account_id.clone(),
            name: entry.name.clone(),
            control: entry.control.clone(),
            account_cancel: entry.cancel.clone(),
        })
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<TuicUserView> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(TuicLiveUserEntry::to_view)
            .collect()
    }

    #[must_use]
    pub fn lookup_user(&self, id: &str) -> Option<TuicUserView> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        state.entries.get(idx).map(TuicLiveUserEntry::to_view)
    }

    /// Returns `(redacted_view, canonical_uuid, password)` for authorized secret-revealing API responses.
    #[must_use]
    pub fn lookup_user_with_secret(&self, id: &str) -> Option<TuicSecretLookup> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        let entry = state.entries.get(idx)?;
        Some((
            entry.to_view(),
            Zeroizing::new(format_canonical_tuic_uuid(&entry.uuid).into_boxed_str()),
            entry.password.clone(),
        ))
    }

    /// Adds a new live TUIC account via `general.api`.
    ///
    /// # Errors
    /// Returns a redacted validation message if fields conflict or capacity is reached.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        connection_policy: &NativeConnectionPolicyPlan,
    ) -> Result<(TuicUserView, Vec<String>), String> {
        if req.username.is_some() || req.flow.is_some() {
            return Err("tuic inbound user does not accept username or flow".to_owned());
        }
        let raw_uuid = req
            .uuid
            .as_deref()
            .ok_or_else(|| "missing required field 'uuid' for tuic user".to_owned())?;
        let password = req.password.as_deref().map_or("", String::as_str);
        let name = req.name.as_deref().unwrap_or("");

        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.len() >= MAX_TUIC_LIVE_ACCOUNTS {
            return Err("tuic inbound user limit reached".to_owned());
        }
        let existing_uuids: Vec<[u8; 16]> = state.entries.iter().map(|e| e.uuid).collect();
        let existing_names: Vec<Box<str>> = state.entries.iter().map(|e| e.name.clone()).collect();
        let validated = validate_tuic_live_user(
            &TuicLiveUserInput {
                raw_uuid,
                password,
                name,
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_uuids,
            &existing_names,
            connection_policy,
        )?;
        let mut warnings = validated.warnings;
        let now_ms = self.now_ms();
        if let Some(exp) = validated.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("created tuic user is already expired".to_owned());
        }
        let entry = TuicLiveUserEntry {
            uuid: validated.uuid,
            password: validated.password,
            account_id: validated.account_id,
            name: validated.name,
            control: validated.control,
            cancel: CancellationToken::new(),
        };
        let view = entry.to_view();
        state.entries.push(entry);
        drop(state);
        Ok((view, warnings))
    }

    /// Patches an existing TUIC account and revokes active sessions if secret/name/policy/status changed.
    ///
    /// # Errors
    /// Returns [`TuicPatchError`] when missing or validation fails.
    pub fn patch_user(
        &self,
        id: &str,
        req: &ApiUserPatchRequest,
        connection_policy: &NativeConnectionPolicyPlan,
        now_ms: i64,
    ) -> Result<TuicPatchOutcome, TuicPatchError> {
        if req.flow.is_some() {
            return Err(TuicPatchError::Validation(
                "tuic inbound user does not accept flow".to_owned(),
            ));
        }
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(TuicPatchError::NotFound)?;

        let (self_id, self_uuid, self_name, mut next_control) = {
            let entry = state.entries.get(idx).ok_or(TuicPatchError::NotFound)?;
            (
                entry.account_id.clone(),
                entry.uuid,
                entry.name.clone(),
                entry.control.clone(),
            )
        };
        let existing_uuids: Vec<[u8; 16]> = state.entries.iter().map(|e| e.uuid).collect();
        let mut warnings = Vec::new();

        let next_name = match req.name.as_deref() {
            Some(name) => {
                validate_tuic_live_name(name, Some(self_uuid), &existing_uuids, &mut warnings)
                    .map_err(TuicPatchError::Validation)?;
                Some(Box::<str>::from(name))
            }
            None => None,
        };

        let next_password = req
            .password
            .as_ref()
            .map(|pw| Zeroizing::new(Box::<str>::from(pw.as_str())));

        if let Some(enabled) = req.enabled {
            next_control.enabled = enabled;
        }
        match req.not_before_unix_ms {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.not_before_unix_ms = None,
            ApiNullableUpdate::Set(v) => next_control.not_before_unix_ms = Some(v),
        }
        match req.expires_at_unix_ms {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.expires_at_unix_ms = None,
            ApiNullableUpdate::Set(v) => next_control.expires_at_unix_ms = Some(v),
        }
        if let (Some(nb), Some(exp)) = (
            next_control.not_before_unix_ms,
            next_control.expires_at_unix_ms,
        ) && exp <= nb
        {
            return Err(TuicPatchError::Validation(
                "account expiresAt must be strictly after notBefore".to_owned(),
            ));
        }
        match &req.policy {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.policy = None,
            ApiNullableUpdate::Set(p) => {
                if p.is_empty() || connection_policy.profile(p).is_none() {
                    return Err(TuicPatchError::Validation(format!(
                        "unknown connectionPolicy profile '{p}'"
                    )));
                }
                next_control.policy = Some(Box::from(p.as_str()));
            }
        }

        let old_entry = state.entries.get_mut(idx).ok_or(TuicPatchError::NotFound)?;
        let name_changed = next_name
            .as_ref()
            .is_some_and(|n| n.as_ref() != self_name.as_ref());
        let secret_changed = next_password
            .as_ref()
            .is_some_and(|pw| pw.as_bytes() != old_entry.password.as_bytes());
        let policy_changed = old_entry.control.policy != next_control.policy;
        let blocked_now = !next_control.is_active_at(now_ms);
        let revoke = name_changed || secret_changed || policy_changed || blocked_now;

        if let Some(name) = next_name {
            old_entry.name = name;
        }
        if let Some(pw) = next_password {
            old_entry.password = pw;
        }
        old_entry.control = next_control;
        if revoke {
            old_entry.cancel.cancel();
            old_entry.cancel = CancellationToken::new();
        }
        let view = old_entry.to_view();
        drop(state);
        if let Some(exp) = view.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("updated tuic user is expired".to_owned());
        }
        Ok((view, revoke.then_some(self_id), warnings))
    }

    /// Deletes an existing user and revokes active sessions (`L14-02`).
    ///
    /// # Errors
    /// Returns [`TuicPatchError`] when missing or removing the final account without `allow_anonymous`.
    pub fn delete_user(
        &self,
        id: &str,
        allow_anonymous: bool,
    ) -> Result<(Box<str>, usize, bool, Vec<String>), TuicPatchError> {
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(TuicPatchError::NotFound)?;
        let remaining = state.entries.len().saturating_sub(1);
        if remaining == 0 && !allow_anonymous {
            return Err(TuicPatchError::Validation(
                "refusing to remove final user from tuic inbound without allowAnonymous: true"
                    .to_owned(),
            ));
        }
        let removed = state.entries.remove(idx);
        removed.cancel.cancel();
        let became_anonymous = remaining == 0;
        drop(state);
        let mut warnings = Vec::new();
        if became_anonymous {
            warnings.push(
                "all tuic users were deleted; inbound now rejects all authentication".to_owned(),
            );
        }
        Ok((removed.account_id, remaining, became_anonymous, warnings))
    }

    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut kicked = 0usize;
        for entry in &mut state.entries {
            if entry.account_id.as_ref() == account_id
                || (!entry.name.is_empty() && entry.name.as_ref() == account_id)
            {
                entry.cancel.cancel();
                entry.cancel = CancellationToken::new();
                kicked += 1;
            }
        }
        kicked
    }

    /// Atomically replaces live users on hot reload, revoking removed or re-keyed accounts.
    pub fn apply_reload_users(&self, next_users: &[NativeTuicInboundUser]) -> Vec<Box<str>> {
        let now_ms = self.now_ms();
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_ids = Vec::new();
        let mut old_by_id: std::collections::BTreeMap<Box<str>, TuicLiveUserEntry> = state
            .entries
            .drain(..)
            .map(|e| (e.account_id.clone(), e))
            .collect();
        let mut next_entries = Vec::with_capacity(next_users.len());
        for user in next_users {
            let id: Box<str> = user.account_id().into();
            if let Some(mut prev) = old_by_id.remove(&id) {
                let changed = prev.password.as_bytes() != user.password().as_bytes()
                    || prev.name.as_ref() != user.name()
                    || prev.control.policy != user.control().policy
                    || !user.control().is_active_at(now_ms);
                if changed {
                    prev.cancel.cancel();
                    prev.cancel = CancellationToken::new();
                    revoked_ids.push(id.clone());
                }
                prev.password = Zeroizing::new(user.password().into());
                prev.name = user.name().into();
                prev.control = user.control().clone();
                next_entries.push(prev);
            } else {
                next_entries.push(TuicLiveUserEntry::from_plan_user(user));
            }
        }
        for (removed_id, entry) in old_by_id {
            entry.cancel.cancel();
            revoked_ids.push(removed_id);
        }
        state.entries = next_entries;
        revoked_ids
    }

    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    pub fn snapshot_digest_map(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, (Box<str>, [u8; 32], NativeAccountControl)> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .entries
            .iter()
            .map(|entry| {
                let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
                ctx.update(&entry.uuid);
                ctx.update(&[0u8]);
                ctx.update(entry.password.as_bytes());
                let mut digest = [0u8; 32];
                digest.copy_from_slice(ctx.finish().as_ref());
                (
                    entry.account_id.clone(),
                    (entry.name.clone(), digest, entry.control.clone()),
                )
            })
            .collect()
    }

    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        let now_ms = self.now_ms();
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.control.is_active_at(now_ms))
            .count()
    }
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_tuic_lookup_uuid(raw: &str) -> Option<[u8; 16]> {
    let trimmed = raw.trim();
    let stripped = if let Some(rest) = trimmed.strip_prefix("urn:uuid:") {
        rest
    } else if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        inner
    } else {
        trimmed
    };
    let bytes = stripped.as_bytes();
    let hex: [u8; 32] = if let Ok(raw32) = <[u8; 32]>::try_from(bytes) {
        raw32
    } else if let Ok(raw36) = <[u8; 36]>::try_from(bytes)
        && raw36[8] == b'-'
        && raw36[13] == b'-'
        && raw36[18] == b'-'
        && raw36[23] == b'-'
    {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&raw36[0..8]);
        buf[8..12].copy_from_slice(&raw36[9..13]);
        buf[12..16].copy_from_slice(&raw36[14..18]);
        buf[16..20].copy_from_slice(&raw36[19..23]);
        buf[20..32].copy_from_slice(&raw36[24..36]);
        buf
    } else {
        return None;
    };
    let mut out = [0u8; 16];
    let (pairs, _) = hex.as_chunks::<2>();
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn find_entry_index(entries: &[TuicLiveUserEntry], id: &str) -> Option<usize> {
    if let Some(pos) = entries.iter().position(|e| e.account_id.as_ref() == id) {
        return Some(pos);
    }
    if !id.is_empty()
        && let Some(pos) = entries.iter().position(|e| e.name.as_ref() == id)
    {
        return Some(pos);
    }
    if let Some(target_uuid) = parse_tuic_lookup_uuid(id) {
        return entries.iter().position(|e| e.uuid == target_uuid);
    }
    let _ = tuic_account_id;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_lookup_normalizes_32hex_braced_urn_and_uppercase_uuids() {
        let uuid: [u8; 16] = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9a,
            0xbc, 0xde,
        ];
        let entries = vec![TuicLiveUserEntry {
            account_id: tuic_account_id(&uuid),
            name: "alice".into(),
            uuid,
            password: Zeroizing::new("secret".into()),
            control: NativeAccountControl::default(),
            cancel: CancellationToken::new(),
        }];

        // Positive: canonical 36-char, uppercase 36-char, 32-char hex (lower/upper), braced, urn:uuid:, name.
        assert_eq!(
            find_entry_index(&entries, "12345678-9abc-4def-8012-3456789abcde"),
            Some(0)
        );
        assert_eq!(
            find_entry_index(&entries, "12345678-9ABC-4DEF-8012-3456789ABCDE"),
            Some(0)
        );
        assert_eq!(
            find_entry_index(&entries, "123456789abc4def80123456789abcde"),
            Some(0)
        );
        assert_eq!(
            find_entry_index(&entries, "123456789ABC4DEF80123456789ABCDE"),
            Some(0)
        );
        assert_eq!(
            find_entry_index(&entries, "{12345678-9abc-4def-8012-3456789abcde}"),
            Some(0)
        );
        assert_eq!(
            find_entry_index(&entries, "urn:uuid:12345678-9abc-4def-8012-3456789abcde"),
            Some(0)
        );
        assert_eq!(find_entry_index(&entries, "alice"), Some(0));

        // Negative: malformed / wrong UUID / uppercase URN prefix do not match.
        assert_eq!(
            find_entry_index(&entries, "123456789abc4def80123456789abcdf"),
            None
        );
        assert_eq!(
            find_entry_index(&entries, "URN:UUID:12345678-9abc-4def-8012-3456789abcde"),
            None
        );
        assert_eq!(find_entry_index(&entries, "not-a-uuid"), None);
    }
}
