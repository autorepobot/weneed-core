// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unconditional `AnyTLS` inbound user credential store and live account runtime.
//!
//! Separated from transport I/O so `InboundAccountManager`, `general.api`, and non-transport
//! builds share uniform redacted account identity (`anytls:<12hex>`), constant-time digest
//! verification, and immediate session revocation on disable/expiry/delete/kick.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, AnyTlsLiveUserInput,
    NativeAccountControl, NativeAnyTlsInboundPlan, NativeAnyTlsInboundUser,
    NativeConnectionPolicyPlan, anytls_account_id, anytls_password_sha256,
    validate_anytls_live_password, validate_anytls_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use crate::ntp_sync::{NtpClock, system_now_unix_ms};

const MAX_ANYTLS_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live `AnyTLS` inbound account (`L04-03`: never exposes raw password).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnyTlsUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Return tuple of [`AnyTlsInboundRuntime::patch_user`]: updated user view, optional account ID to kick, and warnings.
pub type AnyTlsPatchOutcome = (AnyTlsUserView, Option<Box<str>>, Vec<String>);

struct NextAnyTlsPassword {
    password: Zeroizing<Box<str>>,
    sha256: [u8; 32],
    account_id: Box<str>,
}

fn apply_anytls_control_patch(
    old_control: &NativeAccountControl,
    req: &ApiUserPatchRequest,
    policy_plan: &NativeConnectionPolicyPlan,
) -> Result<NativeAccountControl, AnyTlsPatchError> {
    let mut next_control = old_control.clone();
    if let Some(enabled) = req.enabled {
        next_control.enabled = enabled;
    }
    match req.not_before_unix_ms {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.not_before_unix_ms = None,
        ApiNullableUpdate::Set(ts) => next_control.not_before_unix_ms = Some(ts),
    }
    match req.expires_at_unix_ms {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.expires_at_unix_ms = None,
        ApiNullableUpdate::Set(ts) => next_control.expires_at_unix_ms = Some(ts),
    }
    if let (Some(nb), Some(exp)) = (
        next_control.not_before_unix_ms,
        next_control.expires_at_unix_ms,
    ) && exp <= nb
    {
        return Err(AnyTlsPatchError::Validation(
            "account expiresAt must be strictly after notBefore".to_owned(),
        ));
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(pol) => {
            if pol.is_empty() || policy_plan.profile(pol).is_none() {
                return Err(AnyTlsPatchError::Validation(format!(
                    "unknown connectionPolicy profile '{pol}'"
                )));
            }
            next_control.policy = Some(pol.as_str().into());
        }
    }
    Ok(next_control)
}

/// Error returned when mutating one `AnyTLS` live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnyTlsPatchError {
    NotFound,
    Validation(String),
}

/// Authenticated `AnyTLS` user handle bound to a revocable per-account cancellation token.
#[derive(Clone, Debug)]
pub struct AnyTlsAuthenticatedUser {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub account_cancel: CancellationToken,
}

/// Outcome of verifying a 32-byte `SHA256(password)` digest on an `AnyTLS` inbound.
#[derive(Debug)]
pub enum AnyTlsAuthOutcome {
    /// Matched active user.
    Authenticated(AnyTlsAuthenticatedUser),
    /// Matched known credential that is disabled, not-yet-valid, or expired (do not fallback).
    RejectedAccount,
    /// First 8 bytes did not match any configured account bucket (fast-path fallback eligible).
    Prefix8Mismatch,
    /// 8-byte prefix matched a bucket, but full 32-byte constant-time compare failed.
    Digest32Mismatch,
}

#[derive(Clone)]
struct AnyTlsLiveUserEntry {
    password: Zeroizing<Box<str>>,
    password_sha256: [u8; 32],
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl AnyTlsLiveUserEntry {
    fn from_plan_user(user: &NativeAnyTlsInboundUser) -> Self {
        Self {
            password: Zeroizing::new(user.password().into()),
            password_sha256: user.password_sha256(),
            account_id: user.account_id().into(),
            name: user.name().into(),
            control: user.control().clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> AnyTlsUserView {
        AnyTlsUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

struct AnyTlsUsersState {
    entries: Vec<AnyTlsLiveUserEntry>,
    buckets: BTreeMap<[u8; 8], Vec<usize>>,
}

impl AnyTlsUsersState {
    fn from_entries(entries: Vec<AnyTlsLiveUserEntry>) -> Self {
        let mut out = Self {
            entries,
            buckets: BTreeMap::new(),
        };
        out.rebuild_buckets();
        out
    }

    fn rebuild_buckets(&mut self) {
        self.buckets.clear();
        for (idx, entry) in self.entries.iter().enumerate() {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&entry.password_sha256[..8]);
            self.buckets.entry(prefix).or_default().push(idx);
        }
    }
}

struct AnyTlsInboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    users: RwLock<AnyTlsUsersState>,
}

/// Thread-safe live account store for one `AnyTLS` inbound.
#[derive(Clone)]
pub struct AnyTlsInboundRuntime {
    inner: Arc<AnyTlsInboundRuntimeInner>,
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    diff == 0
}

fn find_anytls_entry_index(entries: &[AnyTlsLiveUserEntry], id_or_password: &str) -> Option<usize> {
    if let Some(pos) = entries
        .iter()
        .position(|entry| entry.account_id.as_ref() == id_or_password)
    {
        return Some(pos);
    }
    if id_or_password.is_empty() {
        return None;
    }
    let digest = anytls_password_sha256(id_or_password);
    let mut found = None;
    for (idx, entry) in entries.iter().enumerate() {
        if ct_eq_32(&entry.password_sha256, &digest) && found.is_none() {
            found = Some(idx);
        }
    }
    found
}

impl AnyTlsInboundRuntime {
    /// Builds live account state from a validated `NativeAnyTlsInboundPlan`.
    #[must_use]
    pub fn from_plan(plan: &NativeAnyTlsInboundPlan) -> Self {
        let entries: Vec<AnyTlsLiveUserEntry> = plan
            .users()
            .iter()
            .map(AnyTlsLiveUserEntry::from_plan_user)
            .collect();
        Self {
            inner: Arc::new(AnyTlsInboundRuntimeInner {
                clock: None,
                users: RwLock::new(AnyTlsUsersState::from_entries(entries)),
            }),
        }
    }

    /// Attaches an `NtpClock` so validity windows follow adjusted core time.
    #[must_use]
    pub fn with_clock(self, clock: Arc<NtpClock>) -> Self {
        if let Some(clock_prev) = &self.inner.clock {
            let _ = Arc::ptr_eq(clock_prev, &clock);
            return self;
        }
        let entries = {
            let guard = self
                .inner
                .users
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.entries.clone()
        };
        Self {
            inner: Arc::new(AnyTlsInboundRuntimeInner {
                clock: Some(clock),
                users: RwLock::new(AnyTlsUsersState::from_entries(entries)),
            }),
        }
    }

    fn now_unix_ms(&self) -> i64 {
        self.inner
            .clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |clock| clock.now_unix_ms())
    }

    /// Returns `true` if `prefix` matches at least one configured user's 8-byte SHA-256 prefix.
    #[must_use]
    pub fn check_prefix8(&self, prefix: &[u8; 8]) -> bool {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.buckets.contains_key(prefix)
    }

    /// Authenticates a full 32-byte `SHA256(password)` digest with 8B bucket lookup + constant-time 32B match.
    #[must_use]
    pub fn authenticate(&self, digest: &[u8; 32]) -> AnyTlsAuthOutcome {
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&digest[..8]);
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(candidates) = guard.buckets.get(&prefix) else {
            return AnyTlsAuthOutcome::Prefix8Mismatch;
        };
        let mut matched: Option<usize> = None;
        for &idx in candidates {
            if let Some(entry) = guard.entries.get(idx)
                && ct_eq_32(&entry.password_sha256, digest)
                && matched.is_none()
            {
                matched = Some(idx);
            }
        }
        let Some(entry) = matched.and_then(|idx| guard.entries.get(idx)) else {
            return AnyTlsAuthOutcome::Digest32Mismatch;
        };
        if !entry.control.is_active_at(self.now_unix_ms()) {
            return AnyTlsAuthOutcome::RejectedAccount;
        }
        AnyTlsAuthOutcome::Authenticated(AnyTlsAuthenticatedUser {
            account_id: entry.account_id.clone(),
            name: entry.name.clone(),
            control: entry.control.clone(),
            account_cancel: entry.cancel.clone(),
        })
    }

    /// Returns total live users (including disabled/expired).
    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns currently enabled & time-valid users.
    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        let now_ms = self.now_unix_ms();
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.control.is_active_at(now_ms))
            .count()
    }

    /// Lists all configured/live users in redacted form.
    #[must_use]
    pub fn list_users(&self) -> Vec<AnyTlsUserView> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(AnyTlsLiveUserEntry::to_view)
            .collect()
    }

    /// Looks up one user by `accountId` or credential.
    #[must_use]
    pub fn get_user(&self, id_or_password: &str) -> Option<AnyTlsUserView> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_anytls_entry_index(&guard.entries, id_or_password)?;
        guard.entries.get(idx).map(AnyTlsLiveUserEntry::to_view)
    }

    /// Retrieves full credential view + password for admin `/credential` inspection.
    #[must_use]
    pub fn get_user_credential(
        &self,
        id_or_password: &str,
    ) -> Option<(AnyTlsUserView, Zeroizing<Box<str>>)> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_anytls_entry_index(&guard.entries, id_or_password)?;
        let entry = guard.entries.get(idx)?;
        Some((entry.to_view(), entry.password.clone()))
    }

    /// Adds a live user validated against `connectionPolicy`.
    ///
    /// # Errors
    /// Returns a descriptive error string when validation fails or capacity is reached.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        policy_plan: &NativeConnectionPolicyPlan,
    ) -> Result<(AnyTlsUserView, Vec<String>), String> {
        if req.uuid.is_some() {
            return Err("AnyTLS inbound does not accept uuid; provide password".to_owned());
        }
        if req.username.is_some() {
            return Err("AnyTLS inbound does not accept username; provide password".to_owned());
        }
        if req.flow.is_some() {
            return Err("AnyTLS inbound does not accept flow".to_owned());
        }
        let password = req
            .password
            .as_deref()
            .ok_or_else(|| "AnyTLS user requires password".to_owned())?;
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.len() >= MAX_ANYTLS_LIVE_ACCOUNTS {
            return Err(format!(
                "AnyTLS inbound reached maximum of {MAX_ANYTLS_LIVE_ACCOUNTS} accounts"
            ));
        }
        let existing_digests: Vec<[u8; 32]> = guard
            .entries
            .iter()
            .map(|entry| entry.password_sha256)
            .collect();
        let validated = validate_anytls_live_user(
            &AnyTlsLiveUserInput {
                password,
                name: req.name.as_deref().unwrap_or(""),
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_digests,
            policy_plan,
        )?;
        let entry = AnyTlsLiveUserEntry {
            password: validated.password,
            password_sha256: validated.password_sha256,
            account_id: validated.account_id,
            name: validated.name,
            control: validated.control,
            cancel: CancellationToken::new(),
        };
        let view = entry.to_view();
        guard.entries.push(entry);
        guard.rebuild_buckets();
        Ok((view, Vec::new()))
    }

    /// Patches an existing user and returns `Some(account_id_to_kick)` if active sessions must be torn down.
    ///
    /// # Errors
    /// Returns [`AnyTlsPatchError`] when missing or validation fails.
    pub fn patch_user(
        &self,
        id_or_password: &str,
        req: &ApiUserPatchRequest,
        policy_plan: &NativeConnectionPolicyPlan,
        now_unix_ms: i64,
    ) -> Result<AnyTlsPatchOutcome, AnyTlsPatchError> {
        if req.flow.is_some() {
            return Err(AnyTlsPatchError::Validation(
                "AnyTLS inbound does not accept flow".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_anytls_entry_index(&guard.entries, id_or_password)
            .ok_or(AnyTlsPatchError::NotFound)?;
        let existing_digests: Vec<[u8; 32]> = guard
            .entries
            .iter()
            .map(|entry| entry.password_sha256)
            .collect();

        let (self_digest, old_account_id, old_control, old_name) = {
            let existing = guard.entries.get(idx).ok_or(AnyTlsPatchError::NotFound)?;
            (
                existing.password_sha256,
                existing.account_id.clone(),
                existing.control.clone(),
                existing.name.clone(),
            )
        };

        let next_name: Box<str> = match req.name.as_deref() {
            Some(name) => {
                if name.contains('\0') {
                    return Err(AnyTlsPatchError::Validation(
                        "AnyTLS user name cannot contain NUL bytes".to_owned(),
                    ));
                }
                Box::from(name)
            }
            None => old_name,
        };

        let mut next_password: Option<NextAnyTlsPassword> = None;
        let mut password_changed = false;
        if let Some(raw_pw) = req.password.as_deref() {
            let new_digest =
                validate_anytls_live_password(raw_pw, Some(self_digest), &existing_digests)
                    .map_err(AnyTlsPatchError::Validation)?;
            password_changed = new_digest != self_digest;
            next_password = Some(NextAnyTlsPassword {
                password: Zeroizing::new(raw_pw.as_str().into()),
                sha256: new_digest,
                account_id: anytls_account_id(raw_pw),
            });
        }

        let next_control = apply_anytls_control_patch(&old_control, req, policy_plan)?;
        let revoke = !next_control.is_active_at(now_unix_ms)
            || password_changed
            || next_control.policy != old_control.policy;

        let entry = guard.entries.get_mut(idx).ok_or(AnyTlsPatchError::NotFound)?;
        entry.name = next_name;
        entry.control = next_control;
        if let Some(next_pw) = next_password {
            entry.password = next_pw.password;
            entry.password_sha256 = next_pw.sha256;
            entry.account_id = next_pw.account_id;
        }
        let revoke_account_id = if revoke {
            let old_cancel = std::mem::replace(&mut entry.cancel, CancellationToken::new());
            old_cancel.cancel();
            Some(old_account_id)
        } else {
            None
        };
        let view = entry.to_view();
        if password_changed {
            guard.rebuild_buckets();
        }
        Ok((view, revoke_account_id, Vec::new()))
    }

    /// Removes a user by `accountId` or credential and immediately cancels its active sessions.
    #[must_use]
    pub fn delete_user(&self, id_or_password: &str) -> Option<Box<str>> {
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_anytls_entry_index(&guard.entries, id_or_password)?;
        let removed = guard.entries.remove(idx);
        removed.cancel.cancel();
        guard.rebuild_buckets();
        Some(removed.account_id)
    }

    /// Cancels all active sessions associated with canonical `account_id`.
    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut kicked = 0usize;
        for entry in &mut guard.entries {
            if entry.account_id.as_ref() == account_id {
                let prev = std::mem::replace(&mut entry.cancel, CancellationToken::new());
                prev.cancel();
                kicked += 1;
            }
        }
        kicked
    }

    /// Returns a redacted snapshot keyed by `accountId` for reload-diff reporting (`L14-01`).
    #[must_use]
    pub fn snapshot_digest_map(
        &self,
    ) -> BTreeMap<Box<str>, (Box<str>, [u8; 32], NativeAccountControl)> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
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
}
