// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unconditional `VMess` inbound credential store, replay/session history guard,
//! deterministic drain key, and live user management.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::sync::{Arc, Mutex, RwLock};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand;
use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, NativeAccountControl,
    NativeConnectionPolicyPlan, NativeVmessInboundPlan, NativeVmessInboundUser,
    VmessLiveUserInput, format_canonical_vless_uuid, validate_vmess_live_user,
    validate_vmess_live_user_name,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_vmess_wire::{AuthIdDecipher, AuthIdDecodeOutcome, cmd_key};
use zeroize::Zeroizing;

use crate::ntp_sync::{NtpClock, system_now_unix_ms};

const MAX_VMESS_LIVE_ACCOUNTS: usize = 1024;
/// Standard `VMess` AEAD timestamp tolerance (`±120s`).
pub const VMESS_TIME_WINDOW_SECS: u64 = 120;
const VMESS_REPLAY_RETENTION_SECS: i64 = 240;

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Redacted view of one live `VMess` inbound account (`L04-03`: never exposes raw UUID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmessUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Error returned when mutating one `VMess` live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VmessPatchError {
    NotFound,
    Validation(String),
}

/// Authenticated `VMess` user handle bound to a revocable per-account cancellation token.
#[derive(Clone, Debug)]
pub struct VmessAuthenticatedUser {
    pub uuid: [u8; 16],
    pub cmd_key: [u8; 16],
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub account_cancel: CancellationToken,
}

/// First-stage `AuthID` match candidate passed to header opening and `SessionHistory` commit.
#[derive(Clone, Copy, Debug)]
pub struct VmessHeaderCandidate {
    pub uuid: [u8; 16],
    pub cmd_key: [u8; 16],
    pub auth_id: [u8; 16],
    pub auth_ts: i64,
}

/// Outcome of matching a 16-byte `AuthID` and checking clock/replay/capacity pre-checks.
#[derive(Clone, Copy, Debug)]
pub enum VmessHeaderAuthOutcome {
    Matched(VmessHeaderCandidate),
    Replay,
    CapacityExhausted,
    ClockRollback,
    TimestampOutOfWindow,
    InvalidAuthId,
}

/// Outcome of second-stage `(cmdKey, authID)` + `(uuid, bodyKey, bodyIV)` atomic commit.
#[derive(Clone, Debug)]
pub enum VmessAuthOutcome {
    Authenticated(VmessAuthenticatedUser),
    RejectedAccount,
    Replay,
    CapacityExhausted,
    ClockRollback,
}

#[derive(Clone)]
struct VmessLiveUserEntry {
    uuid: [u8; 16],
    cmd_key: [u8; 16],
    decipher: AuthIdDecipher,
    account_id: Box<str>,
    canonical_uuid: Zeroizing<Box<str>>,
    uuid_sha256: [u8; 32],
    name: Box<str>,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl VmessLiveUserEntry {
    fn from_plan_user(user: &NativeVmessInboundUser) -> Self {
        let uuid = user.id();
        let ck = cmd_key(&uuid);
        Self {
            uuid,
            cmd_key: ck,
            decipher: AuthIdDecipher::from_cmd_key(&ck),
            account_id: user.account_id().into(),
            canonical_uuid: Zeroizing::new(format_canonical_vless_uuid(&uuid).into_boxed_str()),
            uuid_sha256: sha256_bytes(&uuid),
            name: user.name().into(),
            control: user.control().clone(),
            cancel: CancellationToken::new(),
        }
    }

    fn to_view(&self) -> VmessUserView {
        VmessUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

type AuthReplayKey = ([u8; 16], [u8; 16]);
type SessionHistoryKey = ([u8; 16], [u8; 16], [u8; 16]);

struct VmessReplayState {
    max_replays: usize,
    last_observed_now_secs: Option<i64>,
    auth_ids: HashMap<AuthReplayKey, i64>,
    auth_expiry: BinaryHeap<Reverse<(i64, AuthReplayKey)>>,
    session_histories: HashMap<SessionHistoryKey, i64>,
    session_expiry: BinaryHeap<Reverse<(i64, SessionHistoryKey)>>,
}

impl VmessReplayState {
    fn new(max_replays: usize) -> Self {
        Self {
            max_replays: max_replays.max(1),
            last_observed_now_secs: None,
            auth_ids: HashMap::new(),
            auth_expiry: BinaryHeap::new(),
            session_histories: HashMap::new(),
            session_expiry: BinaryHeap::new(),
        }
    }

    fn advance_clock_and_evict(&mut self, now_secs: i64) -> Result<(), ()> {
        if let Some(prev) = self.last_observed_now_secs
            && now_secs < prev
        {
            return Err(());
        }
        self.last_observed_now_secs = Some(now_secs);
        let cutoff = now_secs.saturating_sub(VMESS_REPLAY_RETENTION_SECS);
        while let Some(Reverse((ts, key))) = self.auth_expiry.peek().copied() {
            if ts >= cutoff {
                break;
            }
            self.auth_expiry.pop();
            if self.auth_ids.get(&key).copied() == Some(ts) {
                self.auth_ids.remove(&key);
            }
        }
        while let Some(Reverse((ts, key))) = self.session_expiry.peek().copied() {
            if ts >= cutoff {
                break;
            }
            self.session_expiry.pop();
            if self.session_histories.get(&key).copied() == Some(ts) {
                self.session_histories.remove(&key);
            }
        }
        Ok(())
    }

    fn is_capacity_full(&self) -> bool {
        self.auth_ids.len() >= self.max_replays
            || self.session_histories.len() >= self.max_replays
    }
}

struct VmessInboundRuntimeInner {
    clock: Option<Arc<NtpClock>>,
    users: RwLock<Vec<VmessLiveUserEntry>>,
    replay: Mutex<VmessReplayState>,
    drain_key: hmac::Key,
}

/// Thread-safe live account, replay guard, and deterministic drain runtime for one `VMess` inbound.
#[derive(Clone)]
pub struct VmessInboundRuntime {
    inner: Arc<VmessInboundRuntimeInner>,
}

fn find_vmess_entry_index(entries: &[VmessLiveUserEntry], id_or_uuid: &str) -> Option<usize> {
    entries
        .iter()
        .position(|entry| entry.account_id.as_ref() == id_or_uuid)
        .or_else(|| {
            entries
                .iter()
                .position(|entry| entry.canonical_uuid.as_ref() == id_or_uuid)
        })
}

fn new_drain_key() -> hmac::Key {
    let mut raw = Zeroizing::new([0u8; 32]);
    let _ = rand::fill(&mut *raw);
    hmac::Key::new(hmac::HMAC_SHA256, raw.as_ref())
}

impl VmessInboundRuntime {
    /// Builds live account & isolated replay state from a validated `NativeVmessInboundPlan`.
    #[must_use]
    pub fn from_plan(plan: &NativeVmessInboundPlan) -> Self {
        let entries: Vec<VmessLiveUserEntry> = plan
            .users()
            .iter()
            .map(VmessLiveUserEntry::from_plan_user)
            .collect();
        Self {
            inner: Arc::new(VmessInboundRuntimeInner {
                clock: None,
                users: RwLock::new(entries),
                replay: Mutex::new(VmessReplayState::new(plan.max_replays())),
                drain_key: new_drain_key(),
            }),
        }
    }

    /// Attaches an `NtpClock` so replay validation and validity windows follow adjusted core time.
    #[must_use]
    pub fn with_clock(self, clock: Arc<NtpClock>) -> Self {
        if let Some(prev) = &self.inner.clock {
            let _ = Arc::ptr_eq(prev, &clock);
            return self;
        }
        let entries = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let max_replays = self
            .inner
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_replays;
        Self {
            inner: Arc::new(VmessInboundRuntimeInner {
                clock: Some(clock),
                users: RwLock::new(entries),
                replay: Mutex::new(VmessReplayState::new(max_replays)),
                drain_key: new_drain_key(),
            }),
        }
    }

    fn now_unix_ms(&self) -> i64 {
        self.inner
            .clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |clock| clock.now_unix_ms())
    }

    fn now_unix_secs(&self) -> i64 {
        self.now_unix_ms().div_euclid(1000)
    }

    /// Computes a deterministic per-inbound target byte length (`1024..4096`) from raw probe prefix.
    ///
    /// Used exclusively on raw plaintext TCP (`security: "none"`) AEAD/AuthID failures to thwart
    /// length/timing active-probing side channels without ever leaking secret key material.
    #[must_use]
    pub fn deterministic_drain_target(&self, prefix: &[u8]) -> usize {
        let tag = hmac::sign(&self.inner.drain_key, prefix);
        let bytes = tag.as_ref();
        let prefix4 = bytes
            .split_first_chunk::<4>()
            .map_or([0u8; 4], |(&chunk, _)| chunk);
        let n = u32::from_be_bytes(prefix4) as usize;
        1024 + (n % 3072)
    }

    /// First-stage `AuthID` lookup with clock-rollback pause, `±120s` skew window, replay pre-check,
    /// and Fail-Closed `maxReplays` capacity enforcement.
    #[must_use]
    pub fn authenticate_header(&self, auth_id: &[u8; 16]) -> VmessHeaderAuthOutcome {
        let now_secs = self.now_unix_secs();
        let (rollback, already_seen, full) = {
            let mut replay = self
                .inner
                .replay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if replay.advance_clock_and_evict(now_secs).is_err() {
                return VmessHeaderAuthOutcome::ClockRollback;
            }
            (false, None::<()>, replay.is_capacity_full())
        };
        let _ = (rollback, already_seen);

        let users = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Option<( [u8; 16], [u8; 16], i64 )> = None;
        let mut saw_out_of_window = false;
        for entry in users.iter() {
            match entry
                .decipher
                .decode(auth_id, now_secs, VMESS_TIME_WINDOW_SECS)
            {
                AuthIdDecodeOutcome::Matched { timestamp, .. } => {
                    if matched.is_none() {
                        matched = Some((entry.uuid, entry.cmd_key, timestamp));
                    }
                }
                AuthIdDecodeOutcome::TimestampOutOfWindow { .. } => {
                    saw_out_of_window = true;
                }
                AuthIdDecodeOutcome::CrcMismatch => {}
            }
        }
        drop(users);

        let Some((uuid, ck, auth_ts)) = matched else {
            return if saw_out_of_window {
                VmessHeaderAuthOutcome::TimestampOutOfWindow
            } else {
                VmessHeaderAuthOutcome::InvalidAuthId
            };
        };

        let replay = self
            .inner
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if replay.auth_ids.contains_key(&(ck, *auth_id)) {
            return VmessHeaderAuthOutcome::Replay;
        }
        if full || replay.is_capacity_full() {
            return VmessHeaderAuthOutcome::CapacityExhausted;
        }
        VmessHeaderAuthOutcome::Matched(VmessHeaderCandidate {
            uuid,
            cmd_key: ck,
            auth_id: *auth_id,
            auth_ts,
        })
    }

    /// Second-stage atomic commit checking active lifecycle, `(cmdKey, authID)` replay,
    /// `(uuid, requestKey, requestIV)` `SessionHistory` replay, clock rollback, and `maxReplays`.
    #[must_use]
    pub fn admit_session(
        &self,
        candidate: &VmessHeaderCandidate,
        request_key: [u8; 16],
        request_iv: [u8; 16],
    ) -> VmessAuthOutcome {
        let now_ms = self.now_unix_ms();
        let now_secs = now_ms.div_euclid(1000);
        let mut replay = self
            .inner
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if replay.advance_clock_and_evict(now_secs).is_err() {
            return VmessAuthOutcome::ClockRollback;
        }
        let auth_key = (candidate.cmd_key, candidate.auth_id);
        let session_key = (candidate.uuid, request_key, request_iv);
        if replay.auth_ids.contains_key(&auth_key)
            || replay.session_histories.contains_key(&session_key)
        {
            return VmessAuthOutcome::Replay;
        }
        if replay.is_capacity_full() {
            return VmessAuthOutcome::CapacityExhausted;
        }

        let users = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = users.iter().find(|entry| entry.uuid == candidate.uuid) else {
            return VmessAuthOutcome::RejectedAccount;
        };
        if !entry.control.is_active_at(now_ms) {
            return VmessAuthOutcome::RejectedAccount;
        }
        let authenticated = VmessAuthenticatedUser {
            uuid: entry.uuid,
            cmd_key: entry.cmd_key,
            account_id: entry.account_id.clone(),
            name: entry.name.clone(),
            control: entry.control.clone(),
            account_cancel: entry.cancel.clone(),
        };
        drop(users);

        replay.auth_ids.insert(auth_key, candidate.auth_ts);
        replay.auth_expiry.push(Reverse((candidate.auth_ts, auth_key)));
        replay
            .session_histories
            .insert(session_key, candidate.auth_ts);
        replay
            .session_expiry
            .push(Reverse((candidate.auth_ts, session_key)));

        VmessAuthOutcome::Authenticated(authenticated)
    }

    /// Returns total live users (including disabled/expired).
    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
            .iter()
            .filter(|entry| entry.control.is_active_at(now_ms))
            .count()
    }

    /// Lists all configured/live users in redacted form (`vmess:<12hex>`).
    #[must_use]
    pub fn list_users(&self) -> Vec<VmessUserView> {
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(VmessLiveUserEntry::to_view)
            .collect()
    }

    /// Looks up one user by `accountId` or canonical UUID without exposing UUID in view.
    #[must_use]
    pub fn get_user(&self, id_or_uuid: &str) -> Option<VmessUserView> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vmess_entry_index(&guard, id_or_uuid)?;
        guard.get(idx).map(VmessLiveUserEntry::to_view)
    }

    /// Retrieves redacted view + canonical UUID for privileged admin `/credential` access.
    #[must_use]
    pub fn get_user_credential(
        &self,
        id_or_uuid: &str,
    ) -> Option<(VmessUserView, Zeroizing<Box<str>>)> {
        let guard = self
            .inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vmess_entry_index(&guard, id_or_uuid)?;
        let entry = guard.get(idx)?;
        Some((entry.to_view(), entry.canonical_uuid.clone()))
    }

    /// Dynamically adds one `VMess` user validated against `connectionPolicy`.
    ///
    /// # Errors
    /// Returns a validation message if credentials, `name`, `policy`, or limits fail.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        policy_plan: &NativeConnectionPolicyPlan,
    ) -> Result<(VmessUserView, Vec<String>), String> {
        if req.username.is_some() || req.password.is_some() {
            return Err("VMess inbound does not accept username or password".to_owned());
        }
        let Some(raw_uuid) = req.uuid.as_deref() else {
            return Err("missing required field 'uuid'".to_owned());
        };
        let name_str = req.name.as_deref().unwrap_or("");
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_VMESS_LIVE_ACCOUNTS {
            return Err(format!(
                "VMess inbound reached maximum of {MAX_VMESS_LIVE_ACCOUNTS} accounts"
            ));
        }
        let existing_ids: Vec<[u8; 16]> = guard.iter().map(|entry| entry.uuid).collect();
        let validated = validate_vmess_live_user(
            &VmessLiveUserInput {
                raw_uuid,
                name: name_str,
                flow: req.flow.as_deref(),
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_ids,
            policy_plan,
        )?;
        let ck = cmd_key(&validated.id);
        let entry = VmessLiveUserEntry {
            uuid: validated.id,
            cmd_key: ck,
            decipher: AuthIdDecipher::from_cmd_key(&ck),
            account_id: validated.account_id,
            canonical_uuid: validated.canonical_uuid,
            uuid_sha256: sha256_bytes(&validated.id),
            name: Box::from(name_str),
            control: validated.control,
            cancel: CancellationToken::new(),
        };
        let view = entry.to_view();
        guard.push(entry);
        Ok((view, validated.warnings))
    }

    /// Patches an existing live `VMess` user and returns `(view, revoke_sessions, warnings)`.
    ///
    /// # Errors
    /// Returns [`VmessPatchError::NotFound`] or [`VmessPatchError::Validation`].
    pub fn patch_user(
        &self,
        id_or_uuid: &str,
        req: &ApiUserPatchRequest,
        policy_plan: &NativeConnectionPolicyPlan,
        now_unix_ms: i64,
    ) -> Result<(VmessUserView, bool, Vec<String>), VmessPatchError> {
        if req.password.is_some() {
            return Err(VmessPatchError::Validation(
                "VMess inbound does not accept password".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vmess_entry_index(&guard, id_or_uuid).ok_or(VmessPatchError::NotFound)?;
        let existing_ids: Vec<[u8; 16]> = guard.iter().map(|entry| entry.uuid).collect();
        let (self_id, old_name, old_control) = {
            let current = guard.get(idx).ok_or(VmessPatchError::NotFound)?;
            (current.uuid, current.name.clone(), current.control.clone())
        };
        let next_name: Box<str> = Box::from(req.name.as_deref().unwrap_or(old_name.as_ref()));
        let mut warnings = Vec::new();
        validate_vmess_live_user_name(
            &next_name,
            self_id,
            &existing_ids,
            req.flow.as_deref(),
            &mut warnings,
        )
        .map_err(VmessPatchError::Validation)?;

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
            return Err(VmessPatchError::Validation(
                "account expiresAt must be strictly after notBefore".to_owned(),
            ));
        }
        match &req.policy {
            ApiNullableUpdate::Omitted => {}
            ApiNullableUpdate::Clear => next_control.policy = None,
            ApiNullableUpdate::Set(pol) => {
                if pol.is_empty() || policy_plan.profile(pol).is_none() {
                    return Err(VmessPatchError::Validation(format!(
                        "unknown connectionPolicy profile '{pol}'"
                    )));
                }
                next_control.policy = Some(pol.as_str().into());
            }
        }

        let revoke = !next_control.is_active_at(now_unix_ms)
            || next_control.policy != old_control.policy;

        let entry = guard.get_mut(idx).ok_or(VmessPatchError::NotFound)?;
        entry.name = next_name;
        entry.control = next_control;
        if revoke {
            let prev = std::mem::replace(&mut entry.cancel, CancellationToken::new());
            prev.cancel();
        }
        Ok((entry.to_view(), revoke, warnings))
    }

    /// Deletes a user by `accountId` or canonical UUID and immediately cancels active sessions.
    #[must_use]
    pub fn delete_user(&self, id_or_uuid: &str) -> Option<Box<str>> {
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = find_vmess_entry_index(&guard, id_or_uuid)?;
        let removed = guard.remove(idx);
        removed.cancel.cancel();
        Some(removed.account_id)
    }

    /// Cancels all active sessions associated with canonical `account_id` (`vmess:<12hex>`).
    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut guard = self
            .inner
            .users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut kicked = 0usize;
        for entry in guard.iter_mut() {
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
        self.inner
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|entry| {
                (
                    entry.account_id.clone(),
                    (entry.name.clone(), entry.uuid_sha256, entry.control.clone()),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
    use weneed_vmess_wire::{
        Address, ClientSession, ClientSessionConfig, Command, Destination, Security,
        VmessAuthLengthMode,
    };

    fn parse_vmess_plan(json_extra: &str) -> CoreConfigPlan {
        let raw = format!(
            r#"{{
                "inbound": [{{
                    "tag": "vm-in",
                    "protocol": "vmess",
                    "listen": {{"address": "127.0.0.1", "port": 18080}},
                    "settings": {{
                        "users": [
                            {{"uuid": "11111111-2222-4333-8444-555555555555", "name": "alice"}}
                        ]
                        {json_extra}
                    }}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct", "rules": []}}
            }}"#
        );
        parse_native_config_json(&raw).expect("valid native vmess config")
    }

    #[test]
    fn account_id_format_replay_capacity_and_rollback_guard() {
        let plan = parse_vmess_plan(r#","limits":{"maxReplays":2}"#);
        let inbound_plan = plan.inbounds()[0].vmess().expect("vmess inbound");
        let clock = Arc::new(NtpClock::new(true));
        let base_ms = 1_700_000_000_000i64;
        clock.apply_sample(base_ms - system_now_unix_ms(), system_now_unix_ms(), 1);
        let runtime = VmessInboundRuntime::from_plan(inbound_plan).with_clock(Arc::clone(&clock));

        let view = runtime.list_users();
        assert_eq!(view.len(), 1);
        assert!(view[0].account_id.starts_with("vmess:"));
        assert_eq!(view[0].account_id.len(), 18);

        let uuid: [u8; 16] = [
            0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33, 0x84, 0x44, 0x55, 0x55, 0x55, 0x55,
            0x55, 0x55,
        ];
        let dest = Destination::new(Address::Domain("example.com".to_owned()), 443);

        let make_header = |ts: i64| -> (Vec<u8>, [u8; 16], [u8; 16]) {
            let sess = ClientSession::new_configured(
                uuid,
                ClientSessionConfig {
                    security: Security::Aes128Gcm,
                    command: Command::Tcp,
                    global_padding: false,
                    auth_len: VmessAuthLengthMode::Off,
                    timestamp_unix_secs: Some(ts),
                },
                Some(&dest),
            )
            .expect("client session");
            let mut key = [0u8; 16];
            let mut iv = [0u8; 16];
            // Extract header for open_request_header; unique random key/iv guaranteed per session
            key.copy_from_slice(&sess.header()[0..16]);
            iv.copy_from_slice(&sess.header()[18..34]);
            (sess.header().to_vec(), key, iv)
        };

        // 1st valid session accepted
        let now_s = runtime.now_unix_secs();
        let (h1, _rk1, _ri1) = make_header(now_s);
        let mut auth1 = [0u8; 16];
        auth1.copy_from_slice(&h1[..16]);
        let VmessHeaderAuthOutcome::Matched(c1) = runtime.authenticate_header(&auth1) else {
            panic!("expected auth1 match");
        };
        assert!(matches!(
            runtime.admit_session(&c1, [0x01; 16], [0x02; 16]),
            VmessAuthOutcome::Authenticated(_)
        ));
        // Duplicate AuthID rejected
        assert!(matches!(
            runtime.authenticate_header(&auth1),
            VmessHeaderAuthOutcome::Replay
        ));

        // 2nd valid session with fresh AuthID but SAME SessionHistory (key, iv) rejected!
        let (h2, _, _) = make_header(now_s);
        let mut auth2 = [0u8; 16];
        auth2.copy_from_slice(&h2[..16]);
        let VmessHeaderAuthOutcome::Matched(c2) = runtime.authenticate_header(&auth2) else {
            panic!("expected auth2 match");
        };
        assert!(matches!(
            runtime.admit_session(&c2, [0x01; 16], [0x02; 16]),
            VmessAuthOutcome::Replay
        ));
        // With fresh SessionHistory, 2nd succeeds (fills maxReplays=2)
        assert!(matches!(
            runtime.admit_session(&c2, [0x03; 16], [0x04; 16]),
            VmessAuthOutcome::Authenticated(_)
        ));

        // 3rd valid session hits maxReplays Fail-Closed!
        let (h3, _, _) = make_header(now_s);
        let mut auth3 = [0u8; 16];
        auth3.copy_from_slice(&h3[..16]);
        assert!(matches!(
            runtime.authenticate_header(&auth3),
            VmessHeaderAuthOutcome::CapacityExhausted
        ));

        // Simulated clock rollback pauses all new handshakes until clock catches back up
        let cur_now_ms = clock.now_unix_ms();
        clock.apply_sample(cur_now_ms - 5_000 - system_now_unix_ms(), system_now_unix_ms(), 1);
        assert!(matches!(
            runtime.authenticate_header(&auth3),
            VmessHeaderAuthOutcome::ClockRollback
        ));

        // Advancing beyond 241s catches up past rollback and evicts stale entries
        clock.apply_sample(
            cur_now_ms + 250_000 - system_now_unix_ms(),
            system_now_unix_ms(),
            1,
        );
        let now_s2 = runtime.now_unix_secs();
        let (h4, _, _) = make_header(now_s2);
        let mut auth4 = [0u8; 16];
        auth4.copy_from_slice(&h4[..16]);
        let VmessHeaderAuthOutcome::Matched(c4) = runtime.authenticate_header(&auth4) else {
            panic!("expected eviction to restore capacity after +250s");
        };
        assert!(matches!(
            runtime.admit_session(&c4, [0x05; 16], [0x06; 16]),
            VmessAuthOutcome::Authenticated(_)
        ));
    }

    #[test]
    fn deterministic_drain_is_consistent_and_live_crud_revokes() {
        let plan = parse_vmess_plan("");
        let runtime = VmessInboundRuntime::from_plan(plan.inbounds()[0].vmess().unwrap());
        let p1 = [0xAAu8; 42];
        let d1 = runtime.deterministic_drain_target(&p1);
        let d2 = runtime.deterministic_drain_target(&p1);
        assert_eq!(d1, d2);
        assert!((1024..4096).contains(&d1));

        let policy_plan = NativeConnectionPolicyPlan::default();
        let (added, _) = runtime
            .add_user(
                &ApiUserCreateRequest {
                    expected_config_gen: None,
                    username: None,
                    password: None,
                    token: None,
                    max_realms: None,
                    uuid: Some(Zeroizing::new(
                        "22222222-3333-4444-8555-666666666666".to_owned(),
                    )),
                    name: Some("bob".to_owned()),
                    flow: None,
                    enabled: true,
                    not_before_unix_ms: None,
                    expires_at_unix_ms: None,
                    policy: None,
                    ..Default::default()
                },
                &policy_plan,
            )
            .expect("add bob");
        let kicked = runtime.kick_account(&added.account_id);
        assert_eq!(kicked, 1);
        assert!(runtime.delete_user(&added.account_id).is_some());
        assert_eq!(runtime.total_user_count(), 1);
    }
}
