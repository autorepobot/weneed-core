// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unconditional `hysteriaRealm` coordinator user credential store and live account runtime.
//!
//! Separated from HTTP/TLS/SSE transport I/O so `InboundAccountManager`, `general.api`,
//! and non-transport builds share uniform redacted account identity (`hysteriaRealm:<12hex>`),
//! constant-time Bearer token verification, `maxRealms` policy enforcement, and immediate
//! session/SSE revocation on disable, expiry, delete, `maxRealms` reduction, or kick.

use std::sync::{Arc, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, HysteriaRealmLiveUserInput,
    NativeAccountControl, NativeConnectionPolicyPlan, NativeHysteriaRealmInboundPlan,
    NativeHysteriaRealmInboundUser, hysteria_realm_account_id, validate_hysteria_realm_live_token,
    validate_hysteria_realm_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use weneed_dns::config_driven_dns::state_store::sha256_bytes;
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};

const MAX_HYSTERIA_REALM_LIVE_ACCOUNTS: usize = 1024;

type SessionRevokerHook = Arc<dyn Fn(&str) -> usize + Send + Sync>;
type ActiveRealmCounterHook = Arc<dyn Fn(&str) -> usize + Send + Sync>;

/// Redacted view of one live `hysteriaRealm` coordinator user. Never exposes the token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HysteriaRealmUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub max_realms: u32,
    pub control: NativeAccountControl,
}

/// Return tuple of [`HysteriaRealmInboundRuntime::patch_user`]: updated view, optional account ID to kick, and warnings.
pub type HysteriaRealmPatchOutcome = (HysteriaRealmUserView, Option<Box<str>>, Vec<String>);

/// Redacted per-account entry returned by [`HysteriaRealmInboundRuntime::snapshot_digest_map`].
pub type HysteriaRealmDigestEntry = (Box<str>, [u8; 32], u32, NativeAccountControl);

type ValidatedRealmPatchFields = (
    Option<Box<str>>,
    Option<(Zeroizing<Box<str>>, [u8; 32], Box<str>)>,
);

fn validate_realm_patch_fields(
    entries: &[HysteriaRealmLiveUserEntry],
    idx: usize,
    self_id: &str,
    req: &ApiUserPatchRequest,
) -> Result<ValidatedRealmPatchFields, HysteriaRealmPatchError> {
    let existing_ids: Vec<Box<str>> = entries.iter().map(|e| e.account_id.clone()).collect();
    let existing_id_refs: Vec<&str> = existing_ids.iter().map(Box::as_ref).collect();

    let next_name = match req.name.as_deref() {
        Some(name) => {
            if name.is_empty() || name.contains('\0') {
                return Err(HysteriaRealmPatchError::Validation(
                    "hysteriaRealm user name must be non-empty and free of NUL bytes".to_owned(),
                ));
            }
            if entries
                .iter()
                .enumerate()
                .any(|(other_idx, entry)| other_idx != idx && entry.name.as_ref() == name)
            {
                return Err(HysteriaRealmPatchError::Validation(
                    "duplicate hysteriaRealm user name in inbound".to_owned(),
                ));
            }
            Some(Box::<str>::from(name))
        }
        None => None,
    };

    let next_token = match &req.token {
        Some(new_tok) => {
            let next_id =
                validate_hysteria_realm_live_token(new_tok, Some(self_id), &existing_id_refs)
                    .map_err(HysteriaRealmPatchError::Validation)?;
            let digest = sha256_bytes(new_tok.as_bytes());
            Some((
                Zeroizing::new(Box::<str>::from(new_tok.as_str())),
                digest,
                next_id,
            ))
        }
        None => None,
    };

    Ok((next_name, next_token))
}

fn apply_realm_control_patch(
    base: &NativeAccountControl,
    req: &ApiUserPatchRequest,
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<NativeAccountControl, HysteriaRealmPatchError> {
    let mut next_control = base.clone();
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
        return Err(HysteriaRealmPatchError::Validation(
            "account expiresAt must be strictly after notBefore".to_owned(),
        ));
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(p) => {
            if p.is_empty() || connection_policy.profile(p).is_none() {
                return Err(HysteriaRealmPatchError::Validation(format!(
                    "unknown connectionPolicy profile '{p}'"
                )));
            }
            next_control.policy = Some(Box::from(p.as_str()));
        }
    }
    Ok(next_control)
}

/// Error returned when mutating one `hysteriaRealm` live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HysteriaRealmPatchError {
    NotFound,
    Validation(String),
}

/// Authenticated `hysteriaRealm` user handle bound to a revocable per-account cancellation token.
#[derive(Clone, Debug)]
pub struct HysteriaRealmAuthenticatedUser {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub max_realms: u32,
    pub control: NativeAccountControl,
    pub account_cancel: CancellationToken,
}

/// Outcome of verifying one `Authorization: Bearer <token>` on `hysteriaRealm`.
#[derive(Debug)]
pub enum HysteriaRealmAuthOutcome {
    Authenticated(HysteriaRealmAuthenticatedUser),
    RejectedAccount,
    InvalidCredential,
}

#[derive(Clone)]
struct HysteriaRealmLiveUserEntry {
    token: Zeroizing<Box<str>>,
    token_sha256: [u8; 32],
    account_id: Box<str>,
    name: Box<str>,
    max_realms: u32,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl HysteriaRealmLiveUserEntry {
    fn from_plan_user(user: &NativeHysteriaRealmInboundUser) -> Self {
        Self {
            token: user.token.clone(),
            token_sha256: sha256_bytes(user.token.as_bytes()),
            account_id: user.account_id.clone(),
            name: user.name.clone(),
            max_realms: user.max_realms,
            control: user.control.clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> HysteriaRealmUserView {
        HysteriaRealmUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            max_realms: self.max_realms,
            control: self.control.clone(),
        }
    }
}

struct HysteriaRealmUsersState {
    entries: Vec<HysteriaRealmLiveUserEntry>,
}

struct HysteriaRealmInboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    users: RwLock<HysteriaRealmUsersState>,
    session_revoker: RwLock<Option<SessionRevokerHook>>,
    active_counter: RwLock<Option<ActiveRealmCounterHook>>,
}

/// Thread-safe shared `hysteriaRealm` coordinator user store supporting live CRUD and session revocation.
#[derive(Clone)]
pub struct HysteriaRealmInboundRuntime {
    inner: Arc<HysteriaRealmInboundRuntimeInner>,
}

impl std::fmt::Debug for HysteriaRealmInboundRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HysteriaRealmInboundRuntime")
            .field("total_users", &self.total_user_count())
            .finish_non_exhaustive()
    }
}

impl HysteriaRealmInboundRuntime {
    /// Builds an empty `hysteriaRealm` user runtime.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(HysteriaRealmInboundRuntimeInner {
                clock: None,
                users: RwLock::new(HysteriaRealmUsersState {
                    entries: Vec::new(),
                }),
                session_revoker: RwLock::new(None),
                active_counter: RwLock::new(None),
            }),
        }
    }

    /// Builds a runtime pre-populated with validated static configuration users.
    #[must_use]
    pub fn from_plan(plan: &NativeHysteriaRealmInboundPlan) -> Self {
        let entries = plan
            .users()
            .iter()
            .map(HysteriaRealmLiveUserEntry::from_plan_user)
            .collect();
        Self {
            inner: Arc::new(HysteriaRealmInboundRuntimeInner {
                clock: None,
                users: RwLock::new(HysteriaRealmUsersState { entries }),
                session_revoker: RwLock::new(None),
                active_counter: RwLock::new(None),
            }),
        }
    }

    /// Attaches an NTP-aware clock while preserving existing revocation hooks.
    #[must_use]
    pub fn with_clock(self, clock: Arc<NtpClock>) -> Self {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cloned_entries = state.entries.clone();
        drop(state);
        let revoker = self
            .inner
            .session_revoker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let counter = self
            .inner
            .active_counter
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Self {
            inner: Arc::new(HysteriaRealmInboundRuntimeInner {
                clock: Some(clock),
                users: RwLock::new(HysteriaRealmUsersState {
                    entries: cloned_entries,
                }),
                session_revoker: RwLock::new(revoker),
                active_counter: RwLock::new(counter),
            }),
        }
    }

    /// Installs coordinator callback used to revoke live Realm sessions + SSE streams for `account_id`.
    pub fn set_session_revoker(&self, hook: SessionRevokerHook) {
        *self
            .inner
            .session_revoker
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Installs coordinator callback used to inspect active Realm session count for `account_id`.
    pub fn set_active_counter(&self, hook: ActiveRealmCounterHook) {
        *self
            .inner
            .active_counter
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    fn revoke_coordinator_sessions(&self, account_id: &str) -> usize {
        let hook = self
            .inner
            .session_revoker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        hook.map_or(0, |cb| cb(account_id))
    }

    fn active_realms_for(&self, account_id: &str) -> usize {
        let hook = self
            .inner
            .active_counter
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        hook.map_or(0, |cb| cb(account_id))
    }

    fn now_ms(&self) -> i64 {
        self.inner
            .clock
            .as_deref()
            .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
    }

    /// Verifies a Bearer token using constant-time SHA-256 comparison across all entries.
    #[must_use]
    pub fn verify_bearer_token(&self, token: &str) -> HysteriaRealmAuthOutcome {
        self.verify_bearer_token_at(token, self.now_ms())
    }

    /// Verifies a Bearer token at an explicit timestamp.
    #[must_use]
    pub fn verify_bearer_token_at(&self, token: &str, now_ms: i64) -> HysteriaRealmAuthOutcome {
        if token.is_empty() {
            return HysteriaRealmAuthOutcome::InvalidCredential;
        }
        let presented_digest = sha256_bytes(token.as_bytes());
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.is_empty() {
            return HysteriaRealmAuthOutcome::InvalidCredential;
        }

        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in state.entries.iter().enumerate() {
            let equal = ct_eq_32(&presented_digest, &entry.token_sha256);
            if equal && entry.token.as_bytes() == token.as_bytes() && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        let Some(entry) = matched_idx.and_then(|idx| state.entries.get(idx)) else {
            return HysteriaRealmAuthOutcome::InvalidCredential;
        };
        if !entry.control.is_active_at(now_ms) {
            return HysteriaRealmAuthOutcome::RejectedAccount;
        }
        HysteriaRealmAuthOutcome::Authenticated(HysteriaRealmAuthenticatedUser {
            account_id: entry.account_id.clone(),
            name: entry.name.clone(),
            max_realms: entry.max_realms,
            control: entry.control.clone(),
            account_cancel: entry.cancel.clone(),
        })
    }

    /// Lists configured live users without exposing raw tokens.
    #[must_use]
    pub fn list_users(&self) -> Vec<HysteriaRealmUserView> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(HysteriaRealmLiveUserEntry::to_view)
            .collect()
    }

    /// Looks up one user by `account_id` or `name` without exposing raw tokens.
    #[must_use]
    pub fn get_user(&self, id: &str) -> Option<HysteriaRealmUserView> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        state.entries.get(idx).map(HysteriaRealmLiveUserEntry::to_view)
    }

    /// Returns `(view, token)` for privileged admin credential inspection.
    #[must_use]
    pub fn get_user_credential(&self, id: &str) -> Option<(HysteriaRealmUserView, Zeroizing<Box<str>>)> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        let entry = state.entries.get(idx)?;
        Some((entry.to_view(), entry.token.clone()))
    }

    /// Adds a live `hysteriaRealm` coordinator user via `general.api`.
    ///
    /// # Errors
    /// Returns a validation message on missing/conflicting fields or capacity overflow.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        connection_policy: &NativeConnectionPolicyPlan,
    ) -> Result<(HysteriaRealmUserView, Vec<String>), String> {
        if req.username.is_some()
            || req.uuid.is_some()
            || req.flow.is_some()
            || req.password.is_some()
        {
            return Err(
                "hysteriaRealm inbound user accepts name, token, and optional maxRealms, not username/uuid/flow/password"
                    .to_owned(),
            );
        }
        let name = req
            .name
            .as_deref()
            .ok_or_else(|| "missing required field 'name' for hysteriaRealm user".to_owned())?;
        let token = req
            .token
            .as_deref()
            .ok_or_else(|| "missing required field 'token' for hysteriaRealm user".to_owned())?;

        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.len() >= MAX_HYSTERIA_REALM_LIVE_ACCOUNTS {
            return Err("hysteriaRealm inbound user limit reached".to_owned());
        }
        let existing_names: Vec<&str> = state.entries.iter().map(|e| e.name.as_ref()).collect();
        let existing_ids: Vec<&str> = state
            .entries
            .iter()
            .map(|e| e.account_id.as_ref())
            .collect();
        let validated = validate_hysteria_realm_live_user(
            HysteriaRealmLiveUserInput {
                name,
                token,
                max_realms: req.max_realms.unwrap_or(0),
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            connection_policy,
            &existing_names,
            &existing_ids,
        )?;

        let now_ms = self.now_ms();
        let mut warnings = Vec::new();
        if let Some(exp) = validated.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("created hysteriaRealm user is already expired".to_owned());
        }
        let entry = HysteriaRealmLiveUserEntry {
            token_sha256: sha256_bytes(validated.token.as_bytes()),
            token: validated.token,
            account_id: validated.account_id,
            name: validated.name,
            max_realms: validated.max_realms,
            control: validated.control,
            cancel: CancellationToken::new(),
        };
        let view = entry.to_view();
        state.entries.push(entry);
        drop(state);
        Ok((view, warnings))
    }

    /// Patches an existing `hysteriaRealm` user and immediately revokes active sessions if needed.
    ///
    /// # Errors
    /// Returns [`HysteriaRealmPatchError`] when not found or validation fails.
    pub fn patch_user(
        &self,
        id: &str,
        req: &ApiUserPatchRequest,
        connection_policy: &NativeConnectionPolicyPlan,
        now_ms: i64,
    ) -> Result<HysteriaRealmPatchOutcome, HysteriaRealmPatchError> {
        if req.flow.is_some() || req.password.is_some() {
            return Err(HysteriaRealmPatchError::Validation(
                "hysteriaRealm inbound user does not accept flow or password (use 'token')"
                    .to_owned(),
            ));
        }
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(HysteriaRealmPatchError::NotFound)?;

        let (self_id, self_name, base_control, old_max_realms) = {
            let existing = state
                .entries
                .get(idx)
                .ok_or(HysteriaRealmPatchError::NotFound)?;
            (
                existing.account_id.clone(),
                existing.name.clone(),
                existing.control.clone(),
                existing.max_realms,
            )
        };
        let (next_name, next_token) =
            validate_realm_patch_fields(&state.entries, idx, &self_id, req)?;

        let next_control = apply_realm_control_patch(&base_control, req, connection_policy)?;
        let next_max_realms = req.max_realms.unwrap_or(old_max_realms);
        let active_count = if next_max_realms > 0 {
            self.active_realms_for(&self_id)
        } else {
            0
        };
        let lowered_below_active = next_max_realms > 0
            && (old_max_realms == 0 || next_max_realms < old_max_realms)
            && active_count > next_max_realms as usize;

        let old_entry = state
            .entries
            .get_mut(idx)
            .ok_or(HysteriaRealmPatchError::NotFound)?;
        let name_changed = next_name
            .as_ref()
            .is_some_and(|n| n.as_ref() != self_name.as_ref());
        let secret_changed = next_token.is_some();
        let policy_changed = old_entry.control.policy != next_control.policy;
        let blocked_now = !next_control.is_active_at(now_ms);
        let revoke = name_changed
            || secret_changed
            || policy_changed
            || blocked_now
            || lowered_below_active;

        if let Some(name) = next_name {
            old_entry.name = name;
        }
        if let Some((tok, digest, id)) = next_token {
            old_entry.token = tok;
            old_entry.token_sha256 = digest;
            old_entry.account_id = id;
        }
        old_entry.max_realms = next_max_realms;
        old_entry.control = next_control;
        if revoke {
            old_entry.cancel.cancel();
            old_entry.cancel = CancellationToken::new();
        }
        let view = old_entry.to_view();
        drop(state);
        if revoke {
            let _ = self.revoke_coordinator_sessions(&self_id);
        }
        let mut warnings = Vec::new();
        if let Some(exp) = view.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("updated hysteriaRealm user is expired".to_owned());
        }
        Ok((view, revoke.then_some(self_id), warnings))
    }

    /// Deletes an existing user and revokes its active coordinator sessions/SSE streams.
    ///
    /// # Errors
    /// Returns [`HysteriaRealmPatchError`] when missing or deleting the final user without `allow_anonymous`.
    pub fn delete_user(
        &self,
        id: &str,
        allow_anonymous: bool,
    ) -> Result<(Box<str>, usize, bool, Vec<String>), HysteriaRealmPatchError> {
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(HysteriaRealmPatchError::NotFound)?;
        let remaining = state.entries.len().saturating_sub(1);
        if remaining == 0 && !allow_anonymous {
            return Err(HysteriaRealmPatchError::Validation(
                "refusing to remove final user from hysteriaRealm inbound without allowAnonymous: true"
                    .to_owned(),
            ));
        }
        let removed = state.entries.remove(idx);
        removed.cancel.cancel();
        let became_anonymous = remaining == 0;
        drop(state);
        let _ = self.revoke_coordinator_sessions(&removed.account_id);
        let mut warnings = Vec::new();
        if became_anonymous {
            warnings.push(
                "all hysteriaRealm users were deleted; inbound now rejects all coordinator requests"
                    .to_owned(),
            );
        }
        Ok((removed.account_id, remaining, became_anonymous, warnings))
    }

    /// Revokes all active sessions and open SSE streams associated with `account_id`.
    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut resolved_id: Option<Box<str>> = None;
        let mut kicked = 0usize;
        {
            let mut state = self
                .inner
                .users
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for entry in &mut state.entries {
                if entry.account_id.as_ref() == account_id || entry.name.as_ref() == account_id {
                    entry.cancel.cancel();
                    entry.cancel = CancellationToken::new();
                    resolved_id = Some(entry.account_id.clone());
                    kicked += 1;
                }
            }
        }
        let target = resolved_id.as_deref().unwrap_or(account_id);
        let coordinator_kicked = self.revoke_coordinator_sessions(target);
        coordinator_kicked.max(kicked)
    }

    /// Atomically replaces live users on signal reload, revoking removed or changed accounts.
    pub fn apply_reload_users(&self, next_users: &[NativeHysteriaRealmInboundUser]) -> Vec<Box<str>> {
        let now_ms = self.now_ms();
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_ids = Vec::new();
        let mut old_by_id: std::collections::BTreeMap<Box<str>, HysteriaRealmLiveUserEntry> = state
            .entries
            .drain(..)
            .map(|e| (e.account_id.clone(), e))
            .collect();
        let mut next_entries = Vec::with_capacity(next_users.len());
        for user in next_users {
            let id = user.account_id.clone();
            if let Some(mut prev) = old_by_id.remove(&id) {
                let changed = prev.name != user.name
                    || prev.control.policy != user.control.policy
                    || prev.max_realms != user.max_realms
                    || !user.control.is_active_at(now_ms);
                if changed {
                    prev.cancel.cancel();
                    prev.cancel = CancellationToken::new();
                    revoked_ids.push(id.clone());
                }
                prev.name = user.name.clone();
                prev.max_realms = user.max_realms;
                prev.control = user.control.clone();
                next_entries.push(prev);
            } else {
                next_entries.push(HysteriaRealmLiveUserEntry::from_plan_user(user));
            }
        }
        for (removed_id, entry) in old_by_id {
            entry.cancel.cancel();
            revoked_ids.push(removed_id);
        }
        state.entries = next_entries;
        drop(state);
        for revoked_id in &revoked_ids {
            let _ = self.revoke_coordinator_sessions(revoked_id);
        }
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
    ) -> std::collections::BTreeMap<Box<str>, HysteriaRealmDigestEntry> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.account_id.clone(),
                    (
                        entry.name.clone(),
                        entry.token_sha256,
                        entry.max_realms,
                        entry.control.clone(),
                    ),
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

/// Computes `hysteriaRealm:<12hex>` account ID for one credential token.
#[must_use]
pub fn account_id_for_token(token: &str) -> Box<str> {
    hysteria_realm_account_id(token)
}

fn find_entry_index(entries: &[HysteriaRealmLiveUserEntry], id: &str) -> Option<usize> {
    entries
        .iter()
        .position(|e| e.account_id.as_ref() == id)
        .or_else(|| entries.iter().position(|e| e.name.as_ref() == id))
}

fn ct_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
#[path = "../unit_tests/realm_account_id_lookup_tests.rs"]
mod realm_account_id_lookup_tests;
