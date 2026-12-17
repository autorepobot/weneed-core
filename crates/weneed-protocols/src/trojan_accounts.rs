// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, NativeAccountControl,
    NativeConnectionPolicyPlan, NativeTrojanInboundPlan, NativeTrojanInboundUser,
    TrojanLiveUserInput, VisionPaddingPlan, VlessFlow, trojan_account_id,
    trojan_password_sha224_hex, trojan_vision_sync_marker, validate_trojan_live_flow,
    validate_trojan_live_password, validate_trojan_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use weneed_dns::config_driven_dns::state_store::sha256_bytes;
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use crate::trojan_protocol::{PASSWORD_HASH_HEX_LEN, PasswordHash};

const MAX_TROJAN_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live Trojan inbound account. Omits the password and 56-byte wire hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrojanUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Error returned when mutating one Trojan live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrojanPatchError {
    NotFound,
    Validation(String),
}

/// Converts validated closed-interval config `VisionPaddingPlan` to core `PaddingParameters`.
#[must_use]
pub fn vision_padding_params(plan: VisionPaddingPlan) -> weneed_vision_core::PaddingParameters {
    weneed_stream_transport::vless::vision_padding_params(plan)
}

/// Snapshot of an authenticated Trojan inbound user for routing/stats/policy.
#[derive(Clone)]
pub struct TrojanAuthenticatedUser {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub flow: VlessFlow,
    pub vision_padding: VisionPaddingPlan,
    pub vision_sync_marker: [u8; 16],
    pub control: NativeAccountControl,
    pub cancel: CancellationToken,
}

impl std::fmt::Debug for TrojanAuthenticatedUser {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrojanAuthenticatedUser")
            .field("account_id", &self.account_id)
            .field("name", &self.name)
            .field("flow", &self.flow)
            .field("vision_padding", &self.vision_padding)
            .field("vision_sync_marker", &"[REDACTED]")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Outcome of verifying a 56-byte `SHA224(password)` hex token against the live Trojan user store.
#[derive(Clone, Debug)]
pub enum TrojanAuthOutcome {
    Allowed(TrojanAuthenticatedUser),
    InvalidOrDisabled,
}

#[derive(Clone)]
struct TrojanLiveUserEntry {
    password: Zeroizing<Box<str>>,
    password_sha224_hex: [u8; PASSWORD_HASH_HEX_LEN],
    redacted_digest_sha256: [u8; 32],
    vision_sync_marker: [u8; 16],
    account_id: Box<str>,
    name: Box<str>,
    flow: VlessFlow,
    vision_padding: VisionPaddingPlan,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl TrojanLiveUserEntry {
    fn from_plan(user: &NativeTrojanInboundUser) -> Self {
        Self {
            password: Zeroizing::new(user.password().into()),
            password_sha224_hex: *user.password_sha224_hex(),
            redacted_digest_sha256: domain_redacted_digest(user.password()),
            vision_sync_marker: *user.vision_sync_marker(),
            account_id: user.account_id().into(),
            name: user.name().into(),
            flow: user.flow(),
            vision_padding: user.vision_padding(),
            control: user.control().clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> TrojanUserView {
        TrojanUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

fn domain_redacted_digest(password: &str) -> [u8; 32] {
    let mut material = Zeroizing::new(Vec::with_capacity(32 + password.len()));
    material.extend_from_slice(b"weneed-redacted-digest:trojan:");
    material.extend_from_slice(password.as_bytes());
    sha256_bytes(&material)
}

#[derive(Default)]
struct TrojanUsersState {
    entries: Vec<TrojanLiveUserEntry>,
    buckets: Vec<Option<TrojanLiveUserEntry>>,
}

impl TrojanUsersState {
    fn rebuild_buckets(&mut self) {
        if self.entries.is_empty() {
            self.buckets = vec![None];
        } else {
            self.buckets = self.entries.iter().cloned().map(Some).collect();
        }
    }
}

struct TrojanInboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    allows_vision: bool,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    users: RwLock<TrojanUsersState>,
}

/// Thread-safe live account store for one Trojan inbound.
#[derive(Clone)]
pub struct TrojanInboundRuntime {
    inner: Arc<TrojanInboundRuntimeInner>,
}

#[inline(never)]
fn ct_eq_56(a: &[u8; PASSWORD_HASH_HEX_LEN], b: &[u8; PASSWORD_HASH_HEX_LEN]) -> bool {
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(lhs ^ rhs);
    }
    std::hint::black_box(diff == 0)
}

fn find_trojan_entry_index(entries: &[TrojanLiveUserEntry], id_or_password: &str) -> Option<usize> {
    if let Some(pos) = entries
        .iter()
        .position(|entry| entry.account_id.as_ref() == id_or_password)
    {
        return Some(pos);
    }
    let digest = trojan_password_sha224_hex(id_or_password);
    entries
        .iter()
        .position(|entry| entry.password_sha224_hex == digest)
}

impl TrojanInboundRuntime {
    #[must_use]
    pub fn from_plan(plan: &NativeTrojanInboundPlan, clock: Option<Arc<NtpClock>>) -> Self {
        let entries: Vec<TrojanLiveUserEntry> = plan
            .users()
            .iter()
            .map(TrojanLiveUserEntry::from_plan)
            .collect();
        let mut state = TrojanUsersState {
            entries,
            buckets: Vec::new(),
        };
        state.rebuild_buckets();
        Self {
            inner: Arc::new(TrojanInboundRuntimeInner {
                clock,
                allows_vision: plan.allows_vision(),
                default_flow: plan.default_flow(),
                default_vision_padding: plan.default_vision_padding(),
                users: RwLock::new(state),
            }),
        }
    }

    #[must_use]
    pub fn now_unix_ms(&self) -> i64 {
        self.inner
            .clock
            .as_deref()
            .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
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

    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        let now = self.now_unix_ms();
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .filter(|e| e.control.is_active_at(now))
            .count()
    }

    /// Returns whether every configured entry is inactive / empty (no valid credentials).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total_user_count() == 0
    }

    /// Returns whether the inbound default flow or any live user currently uses Vision.
    #[must_use]
    pub fn has_vision_users(&self) -> bool {
        if self.inner.default_flow == Some(VlessFlow::Vision) {
            return true;
        }
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .any(|entry| entry.flow == VlessFlow::Vision)
    }

    /// Constant-effort verification of the 56-byte lowercase ASCII hex `SHA224(password)` token.
    #[must_use]
    pub fn authenticate_wire_hash(&self, wire_hash: &PasswordHash) -> TrojanAuthOutcome {
        let now_ms = self.now_unix_ms();
        let candidate = wire_hash.as_bytes();
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Option<&TrojanLiveUserEntry> = None;
        for entry in guard.buckets.iter().flatten() {
            let eq = ct_eq_56(candidate, &entry.password_sha224_hex);
            let active = entry.control.is_active_at(now_ms);
            if eq && active {
                matched = Some(entry);
            }
        }
        match matched {
            Some(entry) => TrojanAuthOutcome::Allowed(TrojanAuthenticatedUser {
                account_id: entry.account_id.clone(),
                name: entry.name.clone(),
                flow: entry.flow,
                vision_padding: entry.vision_padding,
                vision_sync_marker: entry.vision_sync_marker,
                control: entry.control.clone(),
                cancel: entry.cancel.clone(),
            }),
            None => TrojanAuthOutcome::InvalidOrDisabled,
        }
    }

    #[must_use]
    pub fn is_user_still_active(&self, account_id: &str) -> bool {
        let now_ms = self.now_unix_ms();
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .iter()
            .any(|e| e.account_id.as_ref() == account_id && e.control.is_active_at(now_ms))
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<TrojanUserView> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .iter()
            .map(TrojanLiveUserEntry::to_view)
            .collect()
    }

    #[must_use]
    pub fn get_user(&self, id_or_password: &str) -> Option<TrojanUserView> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_trojan_entry_index(&guard.entries, id_or_password)?;
        guard.entries.get(idx).map(TrojanLiveUserEntry::to_view)
    }

    #[must_use]
    pub fn get_user_credential(
        &self,
        id_or_password: &str,
    ) -> Option<(TrojanUserView, Zeroizing<String>)> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_trojan_entry_index(&guard.entries, id_or_password)?;
        let entry = guard.entries.get(idx)?;
        Some((
            entry.to_view(),
            Zeroizing::new(entry.password.as_ref().to_owned()),
        ))
    }

    /// Adds one Trojan user dynamically at runtime.
    ///
    /// # Errors
    /// Returns a validation error if duplicate, malformed, or capacity-exceeded.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        policy_plan: &NativeConnectionPolicyPlan,
    ) -> Result<(TrojanUserView, Vec<String>), String> {
        if req.uuid.is_some() || req.username.is_some() {
            return Err(
                "Trojan inbound user requires 'password' and does not accept uuid or username"
                    .to_owned(),
            );
        }
        let Some(password) = req.password.as_deref() else {
            return Err("missing required field 'password'".to_owned());
        };
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.len() >= MAX_TROJAN_LIVE_ACCOUNTS {
            return Err("Trojan live user capacity reached".to_owned());
        }
        let existing_digests: Vec<[u8; PASSWORD_HASH_HEX_LEN]> = guard
            .entries
            .iter()
            .map(|entry| entry.password_sha224_hex)
            .collect();
        let validated = validate_trojan_live_user(
            &TrojanLiveUserInput {
                password,
                name: req.name.as_deref().unwrap_or(""),
                flow: req.flow.as_deref(),
                vision_padding: None,
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_digests,
            self.inner.allows_vision,
            self.inner.default_flow,
            self.inner.default_vision_padding,
            policy_plan,
        )?;
        let redacted_digest_sha256 = domain_redacted_digest(&validated.password);
        let entry = TrojanLiveUserEntry {
            password: validated.password,
            password_sha224_hex: validated.password_sha224_hex,
            redacted_digest_sha256,
            vision_sync_marker: validated.vision_sync_marker,
            account_id: validated.account_id,
            name: validated.name,
            flow: validated.flow,
            vision_padding: validated.vision_padding,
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
    /// Returns [`TrojanPatchError`] when missing or validation fails.
    #[allow(
        clippy::type_complexity,
        reason = "public live-user patch signature returns (view, revoked_account_id, warnings) tuple matching Shadowsocks/VMess APIs"
    )]
    pub fn patch_user(
        &self,
        id_or_password: &str,
        req: &ApiUserPatchRequest,
        policy_plan: &NativeConnectionPolicyPlan,
        now_unix_ms: i64,
    ) -> Result<(TrojanUserView, Option<Box<str>>, Vec<String>), TrojanPatchError> {
        let next_flow_opt = validate_trojan_live_flow(req.flow.as_deref(), self.inner.allows_vision)
            .map_err(TrojanPatchError::Validation)?;
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_trojan_entry_index(&guard.entries, id_or_password)
            .ok_or(TrojanPatchError::NotFound)?;
        let existing_digests: Vec<[u8; PASSWORD_HASH_HEX_LEN]> = guard
            .entries
            .iter()
            .map(|entry| entry.password_sha224_hex)
            .collect();

        let current = guard.entries.get(idx).ok_or(TrojanPatchError::NotFound)?;
        let self_digest = current.password_sha224_hex;
        let old_account_id = current.account_id.clone();
        let old_control = current.control.clone();
        let old_name = current.name.clone();
        let old_flow = current.flow;

        let next_name: Box<str> = match req.name.as_deref() {
            Some(name) => {
                if name.contains('\0') {
                    return Err(TrojanPatchError::Validation(
                        "Trojan user name cannot contain NUL bytes".to_owned(),
                    ));
                }
                Box::from(name)
            }
            None => old_name,
        };

        let mut next_password: Option<PatchedTrojanPassword> = None;
        let mut password_changed = false;
        if let Some(raw_pw) = req.password.as_deref() {
            let new_digest =
                validate_trojan_live_password(raw_pw, Some(self_digest), &existing_digests)
                    .map_err(TrojanPatchError::Validation)?;
            password_changed = new_digest != self_digest;
            next_password = Some(PatchedTrojanPassword {
                password: Zeroizing::new(raw_pw.as_str().into()),
                sha224_hex: new_digest,
                redacted_digest_sha256: domain_redacted_digest(raw_pw),
                vision_sync_marker: trojan_vision_sync_marker(raw_pw),
                account_id: trojan_account_id(raw_pw),
            });
        }

        let next_control = apply_trojan_control_patch(&old_control, req, policy_plan)?;
        let next_flow = next_flow_opt.unwrap_or(old_flow);
        let flow_changed = next_flow != old_flow;
        let revoke = !next_control.is_active_at(now_unix_ms)
            || password_changed
            || flow_changed
            || next_control.policy != old_control.policy;

        let entry = guard
            .entries
            .get_mut(idx)
            .ok_or(TrojanPatchError::NotFound)?;
        entry.name = next_name;
        entry.flow = next_flow;
        if flow_changed && next_flow == VlessFlow::Vision {
            entry.vision_padding = self.inner.default_vision_padding;
        }
        entry.control = next_control;
        if let Some(patched) = next_password {
            entry.password = patched.password;
            entry.password_sha224_hex = patched.sha224_hex;
            entry.redacted_digest_sha256 = patched.redacted_digest_sha256;
            entry.vision_sync_marker = patched.vision_sync_marker;
            entry.account_id = patched.account_id;
        }
        let revoke_account_id = if revoke {
            let old_cancel = std::mem::replace(&mut entry.cancel, CancellationToken::new());
            old_cancel.cancel();
            Some(old_account_id)
        } else {
            None
        };
        let view = entry.to_view();
        if password_changed || revoke {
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
        let idx = find_trojan_entry_index(&guard.entries, id_or_password)?;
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
        if kicked > 0 {
            guard.rebuild_buckets();
        }
        kicked
    }

    /// Returns a redacted snapshot keyed by `accountId` for reload-diff reporting.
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
                        entry.redacted_digest_sha256,
                        entry.control.clone(),
                    ),
                )
            })
            .collect()
    }
}

struct PatchedTrojanPassword {
    password: Zeroizing<Box<str>>,
    sha224_hex: [u8; PASSWORD_HASH_HEX_LEN],
    redacted_digest_sha256: [u8; 32],
    vision_sync_marker: [u8; 16],
    account_id: Box<str>,
}

fn apply_trojan_control_patch(
    old_control: &NativeAccountControl,
    req: &ApiUserPatchRequest,
    policy_plan: &NativeConnectionPolicyPlan,
) -> Result<NativeAccountControl, TrojanPatchError> {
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
        return Err(TrojanPatchError::Validation(
            "account expiresAt must be strictly after notBefore".to_owned(),
        ));
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(pol) => {
            if pol.is_empty() || policy_plan.profile(pol).is_none() {
                return Err(TrojanPatchError::Validation(format!(
                    "unknown connectionPolicy profile '{pol}'"
                )));
            }
            next_control.policy = Some(pol.as_str().into());
        }
    }
    Ok(next_control)
}
