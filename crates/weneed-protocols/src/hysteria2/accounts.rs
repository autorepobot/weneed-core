// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unconditional `Hysteria 2` inbound user credential store and live account runtime.
//!
//! Separated from QUIC/HTTP/3 transport I/O so `InboundAccountManager`, `general.api`,
//! and non-transport builds share uniform redacted account identity (`hysteria2:<12hex>`),
//! constant-time verification, and immediate session revocation on disable/expiry/delete/kick.

use std::sync::{Arc, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, Hysteria2LiveUserInput,
    NativeAccountControl, NativeConnectionPolicyPlan, NativeHysteria2InboundPlan,
    NativeHysteria2InboundUser, hysteria2_account_id, validate_hysteria2_live_password,
    validate_hysteria2_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use weneed_dns::config_driven_dns::state_store::sha256_bytes;
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};

const MAX_HYSTERIA2_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live `Hysteria 2` inbound account. Never exposes the raw password.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hysteria2UserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Return tuple of [`Hysteria2InboundRuntime::patch_user`]: updated user view, optional account ID to kick, and warnings.
pub type Hysteria2PatchOutcome = (Hysteria2UserView, Option<Box<str>>, Vec<String>);

fn apply_hysteria2_control_patch(
    base: &NativeAccountControl,
    req: &ApiUserPatchRequest,
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<NativeAccountControl, Hysteria2PatchError> {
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
        return Err(Hysteria2PatchError::Validation(
            "account expiresAt must be strictly after notBefore".to_owned(),
        ));
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(p) => {
            if p.is_empty() || connection_policy.profile(p).is_none() {
                return Err(Hysteria2PatchError::Validation(format!(
                    "unknown connectionPolicy profile '{p}'"
                )));
            }
            next_control.policy = Some(Box::from(p.as_str()));
        }
    }
    Ok(next_control)
}

/// Error returned when mutating one `Hysteria 2` live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Hysteria2PatchError {
    NotFound,
    Validation(String),
}

/// Authenticated `Hysteria 2` user handle bound to a revocable per-account cancellation token.
#[derive(Clone, Debug)]
pub struct Hysteria2AuthenticatedUser {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub account_cancel: CancellationToken,
}

/// Outcome of verifying one `Hysteria-Auth` header on a `Hysteria 2` inbound.
#[derive(Debug)]
pub enum Hysteria2AuthOutcome {
    /// Matched active user.
    Authenticated(Hysteria2AuthenticatedUser),
    /// Matched known credential that is disabled, not-yet-valid, or expired.
    RejectedAccount,
    /// Empty user store or unknown password (caller responds with masquerade).
    InvalidCredential,
}

#[derive(Clone)]
struct Hysteria2LiveUserEntry {
    password: Zeroizing<Box<str>>,
    password_sha256: [u8; 32],
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl Hysteria2LiveUserEntry {
    fn from_plan_user(user: &NativeHysteria2InboundUser) -> Self {
        Self {
            password: Zeroizing::new(user.password().into()),
            password_sha256: sha256_bytes(user.password().as_bytes()),
            account_id: user.account_id().into(),
            name: user.name().into(),
            control: user.control().clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> Hysteria2UserView {
        Hysteria2UserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

struct Hysteria2UsersState {
    entries: Vec<Hysteria2LiveUserEntry>,
}

struct Hysteria2InboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    users: RwLock<Hysteria2UsersState>,
}

/// Thread-safe shared `Hysteria 2` inbound user store supporting live CRUD and immediate session revocation.
#[derive(Clone)]
pub struct Hysteria2InboundRuntime {
    inner: Arc<Hysteria2InboundRuntimeInner>,
}

impl std::fmt::Debug for Hysteria2InboundRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Hysteria2InboundRuntime")
            .field("total_users", &self.total_user_count())
            .finish_non_exhaustive()
    }
}

impl Hysteria2InboundRuntime {
    /// Builds an empty `Hysteria 2` inbound user runtime.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(Hysteria2InboundRuntimeInner {
                clock: None,
                users: RwLock::new(Hysteria2UsersState {
                    entries: Vec::new(),
                }),
            }),
        }
    }

    /// Builds a runtime pre-populated with validated static configuration users.
    #[must_use]
    pub fn from_plan(plan: &NativeHysteria2InboundPlan) -> Self {
        let entries = plan
            .users()
            .iter()
            .map(Hysteria2LiveUserEntry::from_plan_user)
            .collect();
        Self {
            inner: Arc::new(Hysteria2InboundRuntimeInner {
                clock: None,
                users: RwLock::new(Hysteria2UsersState { entries }),
            }),
        }
    }

    /// Attaches an NTP-aware clock for accurate `notBefore` / `expiresAt` validation.
    #[must_use]
    pub fn with_clock(self, clock: Arc<NtpClock>) -> Self {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cloned_entries = state.entries.clone();
        drop(state);
        Self {
            inner: Arc::new(Hysteria2InboundRuntimeInner {
                clock: Some(clock),
                users: RwLock::new(Hysteria2UsersState {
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

    /// Verifies an incoming `Hysteria-Auth` header value using the attached clock.
    #[must_use]
    pub fn verify_auth(&self, raw_auth: &str) -> Hysteria2AuthOutcome {
        self.verify_auth_at(raw_auth, self.now_ms())
    }

    /// Verifies an incoming `Hysteria-Auth` header value against a specific timestamp.
    #[must_use]
    pub fn verify_auth_at(&self, raw_auth: &str, now_ms: i64) -> Hysteria2AuthOutcome {
        if raw_auth.is_empty() {
            return Hysteria2AuthOutcome::InvalidCredential;
        }
        let presented_digest = sha256_bytes(raw_auth.as_bytes());
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.is_empty() {
            return Hysteria2AuthOutcome::InvalidCredential;
        }

        // Compare SHA-256 digests across every configured entry without early exit.
        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in state.entries.iter().enumerate() {
            let equal = ct_eq_32(&presented_digest, &entry.password_sha256);
            if equal && entry.password.as_bytes() == raw_auth.as_bytes() && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        let Some(entry) = matched_idx.and_then(|idx| state.entries.get(idx)) else {
            return Hysteria2AuthOutcome::InvalidCredential;
        };
        if !entry.control.is_active_at(now_ms) {
            return Hysteria2AuthOutcome::RejectedAccount;
        }
        Hysteria2AuthOutcome::Authenticated(Hysteria2AuthenticatedUser {
            account_id: entry.account_id.clone(),
            name: entry.name.clone(),
            control: entry.control.clone(),
            account_cancel: entry.cancel.clone(),
        })
    }

    /// Lists all configured live accounts without exposing raw secrets.
    #[must_use]
    pub fn list_users(&self) -> Vec<Hysteria2UserView> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .entries
            .iter()
            .map(Hysteria2LiveUserEntry::to_view)
            .collect()
    }

    /// Finds one account by `account_id` or `name` without exposing raw secrets.
    #[must_use]
    pub fn get_user(&self, id: &str) -> Option<Hysteria2UserView> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        state.entries.get(idx).map(Hysteria2LiveUserEntry::to_view)
    }

    /// Returns `(view, password)` for high-privilege admin credential inspection.
    #[must_use]
    pub fn get_user_credential(&self, id: &str) -> Option<(Hysteria2UserView, Zeroizing<Box<str>>)> {
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id)?;
        let entry = state.entries.get(idx)?;
        Some((entry.to_view(), entry.password.clone()))
    }

    /// Adds a new live `Hysteria 2` account via `general.api`.
    ///
    /// # Errors
    /// Returns a validation error message if fields conflict or capacity is reached.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        connection_policy: &NativeConnectionPolicyPlan,
    ) -> Result<(Hysteria2UserView, Vec<String>), String> {
        if req.username.is_some() || req.uuid.is_some() || req.flow.is_some() {
            return Err(
                "hysteria2 inbound user accepts name and password, not username/uuid/flow"
                    .to_owned(),
            );
        }
        let name = req
            .name
            .as_deref()
            .ok_or_else(|| "missing required field 'name' for hysteria2 user".to_owned())?;
        let password = req
            .password
            .as_deref()
            .ok_or_else(|| "missing required field 'password' for hysteria2 user".to_owned())?;
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.len() >= MAX_HYSTERIA2_LIVE_ACCOUNTS {
            return Err("hysteria2 inbound user limit reached".to_owned());
        }
        let existing_names: Vec<Box<str>> = state.entries.iter().map(|e| e.name.clone()).collect();
        let existing_ids: Vec<Box<str>> = state
            .entries
            .iter()
            .map(|e| e.account_id.clone())
            .collect();
        let validated = validate_hysteria2_live_user(
            &Hysteria2LiveUserInput {
                name,
                password,
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_names,
            &existing_ids,
            connection_policy,
        )?;
        let now_ms = self.now_ms();
        let mut warnings = Vec::new();
        if let Some(exp) = validated.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("created hysteria2 user is already expired".to_owned());
        }
        let entry = Hysteria2LiveUserEntry {
            password_sha256: sha256_bytes(validated.password.as_bytes()),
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

    /// Patches an existing `Hysteria 2` account and cancels active sessions when revoked or re-keyed.
    ///
    /// # Errors
    /// Returns [`Hysteria2PatchError`] when missing or validation fails.
    pub fn patch_user(
        &self,
        id: &str,
        req: &ApiUserPatchRequest,
        connection_policy: &NativeConnectionPolicyPlan,
        now_ms: i64,
    ) -> Result<Hysteria2PatchOutcome, Hysteria2PatchError> {
        if req.flow.is_some() {
            return Err(Hysteria2PatchError::Validation(
                "hysteria2 inbound user does not accept flow".to_owned(),
            ));
        }
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(Hysteria2PatchError::NotFound)?;

        let existing_ids: Vec<Box<str>> = state
            .entries
            .iter()
            .map(|e| e.account_id.clone())
            .collect();
        let (self_id, self_name, base_control) = {
            let existing = state.entries.get(idx).ok_or(Hysteria2PatchError::NotFound)?;
            (
                existing.account_id.clone(),
                existing.name.clone(),
                existing.control.clone(),
            )
        };

        let next_name = match req.name.as_deref() {
            Some(name) => {
                if name.is_empty() || name.contains('\0') {
                    return Err(Hysteria2PatchError::Validation(
                        "Hysteria 2 user name must be non-empty and free of NUL bytes".to_owned(),
                    ));
                }
                if state
                    .entries
                    .iter()
                    .enumerate()
                    .any(|(other_idx, entry)| other_idx != idx && entry.name.as_ref() == name)
                {
                    return Err(Hysteria2PatchError::Validation(
                        "duplicate Hysteria 2 user name in inbound".to_owned(),
                    ));
                }
                Some(Box::<str>::from(name))
            }
            None => None,
        };

        let next_password = match &req.password {
            Some(new_pass) => {
                let next_id = validate_hysteria2_live_password(
                    new_pass,
                    Some(self_id.as_ref()),
                    &existing_ids,
                )
                .map_err(Hysteria2PatchError::Validation)?;
                let digest = sha256_bytes(new_pass.as_bytes());
                Some((
                    Zeroizing::new(Box::<str>::from(new_pass.as_str())),
                    digest,
                    next_id,
                ))
            }
            None => None,
        };

        let next_control = apply_hysteria2_control_patch(&base_control, req, connection_policy)?;

        let old_entry = state
            .entries
            .get_mut(idx)
            .ok_or(Hysteria2PatchError::NotFound)?;
        let name_changed = next_name
            .as_ref()
            .is_some_and(|n| n.as_ref() != self_name.as_ref());
        let secret_changed = next_password.is_some();
        let policy_changed = old_entry.control.policy != next_control.policy;
        let blocked_now = !next_control.is_active_at(now_ms);
        let revoke = name_changed || secret_changed || policy_changed || blocked_now;

        if let Some(name) = next_name {
            old_entry.name = name;
        }
        if let Some((pw, digest, id)) = next_password {
            old_entry.password = pw;
            old_entry.password_sha256 = digest;
            old_entry.account_id = id;
        }
        old_entry.control = next_control;
        if revoke {
            old_entry.cancel.cancel();
            old_entry.cancel = CancellationToken::new();
        }
        let view = old_entry.to_view();
        drop(state);
        let mut warnings = Vec::new();
        if let Some(exp) = view.control.expires_at_unix_ms
            && exp <= now_ms
        {
            warnings.push("updated hysteria2 user is expired".to_owned());
        }
        Ok((view, revoke.then_some(self_id), warnings))
    }

    /// Deletes an existing user and cancels active sessions.
    ///
    /// # Errors
    /// Returns [`Hysteria2PatchError`] when not found or deleting the last user without `allow_anonymous`.
    pub fn delete_user(
        &self,
        id: &str,
        allow_anonymous: bool,
    ) -> Result<(Box<str>, usize, bool, Vec<String>), Hysteria2PatchError> {
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_entry_index(&state.entries, id).ok_or(Hysteria2PatchError::NotFound)?;
        let remaining = state.entries.len().saturating_sub(1);
        if remaining == 0 && !allow_anonymous {
            return Err(Hysteria2PatchError::Validation(
                "refusing to remove final user from hysteria2 inbound without allowAnonymous: true"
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
                "all hysteria2 users were deleted; inbound now fails all authentication to masquerade"
                    .to_owned(),
            );
        }
        Ok((removed.account_id, remaining, became_anonymous, warnings))
    }

    /// Revokes all active sessions associated with one `account_id`.
    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut kicked = 0usize;
        for entry in &mut state.entries {
            if entry.account_id.as_ref() == account_id || entry.name.as_ref() == account_id {
                entry.cancel.cancel();
                entry.cancel = CancellationToken::new();
                kicked += 1;
            }
        }
        kicked
    }

    /// Atomically replaces live users on signal reload, revoking removed or changed accounts.
    pub fn apply_reload_users(&self, next_users: &[NativeHysteria2InboundUser]) -> Vec<Box<str>> {
        let now_ms = self.now_ms();
        let mut state = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_ids = Vec::new();
        let mut old_by_id: std::collections::BTreeMap<Box<str>, Hysteria2LiveUserEntry> = state
            .entries
            .drain(..)
            .map(|e| (e.account_id.clone(), e))
            .collect();
        let mut next_entries = Vec::with_capacity(next_users.len());
        for user in next_users {
            let id: Box<str> = user.account_id().into();
            if let Some(mut prev) = old_by_id.remove(&id) {
                let changed = prev.name.as_ref() != user.name()
                    || prev.control.policy != user.control().policy
                    || !user.control().is_active_at(now_ms);
                if changed {
                    prev.cancel.cancel();
                    prev.cancel = CancellationToken::new();
                    revoked_ids.push(id.clone());
                }
                prev.name = user.name().into();
                prev.control = user.control().clone();
                next_entries.push(prev);
            } else {
                next_entries.push(Hysteria2LiveUserEntry::from_plan_user(user));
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
                (
                    entry.account_id.clone(),
                    (
                        entry.name.clone(),
                        entry.password_sha256,
                        entry.control.clone(),
                    ),
                )
            })
            .collect()
    }

    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        let now_ms = self.now_ms();
        let state = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .entries
            .iter()
            .filter(|entry| entry.control.is_active_at(now_ms))
            .count()
    }
}

/// Computes `hysteria2:<12hex>` account ID for one credential password.
#[must_use]
pub fn account_id_for_password(password: &str) -> Box<str> {
    hysteria2_account_id(password)
}

fn find_entry_index(entries: &[Hysteria2LiveUserEntry], id: &str) -> Option<usize> {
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
#[path = "../unit_tests/hy2_account_id_lookup_tests.rs"]
mod hy2_account_id_lookup_tests;
