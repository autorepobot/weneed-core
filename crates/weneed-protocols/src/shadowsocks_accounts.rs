#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Runtime account, relay destination, and per-inbound replay state store for Shadowsocks.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use aws_lc_rs::digest::{SHA256, digest};

use weneed_config_adapter::{
    AddressPlan, ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest,
    NativeAccountControl, NativeConnectionPolicyPlan, NativeShadowsocksInboundMode,
    NativeShadowsocksInboundPlan, ShadowsocksLiveUserInput, ShadowsocksMethod,
    validate_shadowsocks_live_password, validate_shadowsocks_live_user,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use crate::shadowsocks_replay::{
    LegacyMultiUserUdpGuard, PingPongBloomFilter, Ss2022SaltReplayCache,
};
use crate::shadowsocks_udp::Ss2022UdpServerSessionTable;
use crate::shadowsocks_stream::{ServerEihLookup, ServerKeyCandidate, ServerRelayLookup};

const MAX_SHADOWSOCKS_LIVE_ACCOUNTS: usize = 1024;

/// Redacted view of one live Shadowsocks inbound account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowsocksUserView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
}

/// Error returned when mutating one Shadowsocks live user fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShadowsocksPatchError {
    NotFound,
    Validation(String),
}

/// Authenticated Shadowsocks user snapshot for routing/stats/cancellation.
#[derive(Clone, Debug)]
pub struct ShadowsocksAuthenticatedAccount {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub control: NativeAccountControl,
    pub cancel: CancellationToken,
}

#[derive(Clone)]
struct LiveUserEntry {
    master_key: Zeroizing<Vec<u8>>,
    raw_password: Option<Zeroizing<Box<str>>>,
    eih_id: Option<[u8; 16]>,
    account_id: Box<str>,
    name: Box<str>,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

impl LiveUserEntry {
    fn to_view(&self) -> ShadowsocksUserView {
        ShadowsocksUserView {
            account_id: self.account_id.clone(),
            name: self.name.clone(),
            control: self.control.clone(),
        }
    }
}

#[derive(Clone)]
struct RelayDestEntry {
    account_id: Box<str>,
    name: Box<str>,
    next_psk: Zeroizing<Vec<u8>>,
    eih_id: [u8; 16],
    address: AddressPlan,
    port: u16,
    control: NativeAccountControl,
    cancel: CancellationToken,
}

struct MutableState {
    is_multi_user: bool,
    is_relay: bool,
    server_psk: Option<Zeroizing<Vec<u8>>>,
    users: Vec<LiveUserEntry>,
    eih_index: HashMap<[u8; 16], usize>,
    relays: Vec<RelayDestEntry>,
    relay_eih_index: HashMap<[u8; 16], usize>,
}

impl MutableState {
    fn rebuild_indexes(&mut self) {
        self.eih_index.clear();
        for (idx, u) in self.users.iter().enumerate() {
            if let Some(eih) = u.eih_id {
                self.eih_index.insert(eih, idx);
            }
        }
        self.relay_eih_index.clear();
        for (idx, r) in self.relays.iter().enumerate() {
            self.relay_eih_index.insert(r.eih_id, idx);
        }
    }
}

struct ShadowsocksInboundRuntimeInner {
    method: ShadowsocksMethod,
    udp_relay: bool,
    clock: Option<Arc<NtpClock>>,
    ss2022_salt_cache: Option<Ss2022SaltReplayCache>,
    ss2022_udp_windows: Option<Ss2022UdpServerSessionTable>,
    legacy_bloom: Option<PingPongBloomFilter>,
    legacy_udp_guard: Option<LegacyMultiUserUdpGuard>,
    state: RwLock<MutableState>,
}

/// Thread-safe, hot-mutable inbound account & per-inbound anti-replay runtime for Shadowsocks.
#[derive(Clone)]
pub struct ShadowsocksInboundRuntime {
    inner: Arc<ShadowsocksInboundRuntimeInner>,
}

impl ShadowsocksInboundRuntime {
    #[must_use]
    pub fn from_plan(plan: &NativeShadowsocksInboundPlan, clock: Option<Arc<NtpClock>>) -> Self {
        let method = plan.method();
        let mutable = build_initial_mutable_state(plan);
        let is_multi_user = mutable.is_multi_user;
        let is_relay = mutable.is_relay;

        let ss2022_salt_cache = if method.is_2022() && !is_relay {
            let max_replays = plan.limits().map_or(65_536, |l| l.max_replays);
            Some(Ss2022SaltReplayCache::new(max_replays, clock.clone()))
        } else {
            None
        };
        let ss2022_udp_windows = if method.is_2022() && !is_relay {
            Some(Ss2022UdpServerSessionTable::new())
        } else {
            None
        };
        let legacy_bloom = if method.is_legacy_aead() {
            Some(PingPongBloomFilter::new_server())
        } else {
            None
        };
        let legacy_udp_guard = if method.is_legacy_aead() && is_multi_user {
            Some(LegacyMultiUserUdpGuard::new())
        } else {
            None
        };

        Self {
            inner: Arc::new(ShadowsocksInboundRuntimeInner {
                method,
                udp_relay: plan.udp_relay(),
                clock,
                ss2022_salt_cache,
                ss2022_udp_windows,
                legacy_bloom,
                legacy_udp_guard,
                state: RwLock::new(mutable),
            }),
        }
    }

    #[must_use]
    pub fn method(&self) -> ShadowsocksMethod {
        self.inner.method
    }

    #[must_use]
    pub fn udp_relay(&self) -> bool {
        self.inner.udp_relay
    }

    #[must_use]
    pub fn now_unix_ms(&self) -> i64 {
        self.inner
            .clock
            .as_deref()
            .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
    }

    #[must_use]
    pub fn clock(&self) -> Option<&NtpClock> {
        self.inner.clock.as_deref()
    }

    #[must_use]
    pub fn clock_arc(&self) -> Option<Arc<NtpClock>> {
        self.inner.clock.clone()
    }

    #[must_use]
    pub fn salt_cache(&self) -> Option<&Ss2022SaltReplayCache> {
        self.inner.ss2022_salt_cache.as_ref()
    }

    #[must_use]
    pub fn udp_windows(&self) -> Option<&Ss2022UdpServerSessionTable> {
        self.inner.ss2022_udp_windows.as_ref()
    }

    #[must_use]
    pub fn legacy_bloom(&self) -> Option<&PingPongBloomFilter> {
        self.inner.legacy_bloom.as_ref()
    }

    #[must_use]
    pub fn legacy_udp_guard(&self) -> Option<&LegacyMultiUserUdpGuard> {
        self.inner.legacy_udp_guard.as_ref()
    }

    pub fn server_psk(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .server_psk
            .clone()
    }

    pub fn is_eih_multi_user(&self) -> bool {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.is_multi_user && self.inner.method.is_2022_aes()
    }

    pub fn is_relay(&self) -> bool {
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_relay
    }

    /// Snapshots active key candidates for single-user or legacy AEAD multi-user handshakes.
    pub fn active_candidates(&self) -> Vec<ServerKeyCandidate> {
        let now_ms = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.users
            .iter()
            .filter(|u| u.control.is_active_at(now_ms))
            .map(|u| ServerKeyCandidate {
                account_id: u.account_id.clone(),
                master_key: u.master_key.clone(),
            })
            .collect()
    }

    /// Looks up full session metadata by `account_id` after handshake succeeds.
    pub fn authenticate_by_account_id(
        &self,
        account_id: &str,
    ) -> Option<ShadowsocksAuthenticatedAccount> {
        let now_ms = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays
                .iter()
                .find(|r| r.account_id.as_ref() == account_id && r.control.is_active_at(now_ms))
                .map(|r| ShadowsocksAuthenticatedAccount {
                    account_id: r.account_id.clone(),
                    name: r.name.clone(),
                    control: r.control.clone(),
                    cancel: r.cancel.clone(),
                })
        } else {
            g.users
                .iter()
                .find(|u| u.account_id.as_ref() == account_id && u.control.is_active_at(now_ms))
                .map(|u| ShadowsocksAuthenticatedAccount {
                    account_id: u.account_id.clone(),
                    name: u.name.clone(),
                    control: u.control.clone(),
                    cancel: u.cancel.clone(),
                })
        }
    }

    #[must_use]
    pub fn supports_live_user_api(&self) -> bool {
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_multi_user
    }

    #[must_use]
    pub fn total_user_count(&self) -> usize {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays.len()
        } else {
            g.users.len()
        }
    }

    #[must_use]
    pub fn enabled_user_count(&self) -> usize {
        let now = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays
                .iter()
                .filter(|r| r.control.is_active_at(now))
                .count()
        } else {
            g.users
                .iter()
                .filter(|u| u.control.is_active_at(now))
                .count()
        }
    }

    #[must_use]
    pub fn is_user_still_active(&self, account_id: &str) -> bool {
        let now = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays
                .iter()
                .any(|r| r.account_id.as_ref() == account_id && r.control.is_active_at(now))
        } else {
            g.users
                .iter()
                .any(|u| u.account_id.as_ref() == account_id && u.control.is_active_at(now))
        }
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<ShadowsocksUserView> {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays
                .iter()
                .map(|r| ShadowsocksUserView {
                    account_id: r.account_id.clone(),
                    name: r.name.clone(),
                    control: r.control.clone(),
                })
                .collect()
        } else {
            g.users.iter().map(LiveUserEntry::to_view).collect()
        }
    }

    #[must_use]
    pub fn get_user(&self, account_id: &str) -> Option<ShadowsocksUserView> {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.is_relay {
            g.relays
                .iter()
                .find(|r| r.account_id.as_ref() == account_id)
                .map(|r| ShadowsocksUserView {
                    account_id: r.account_id.clone(),
                    name: r.name.clone(),
                    control: r.control.clone(),
                })
        } else {
            g.users
                .iter()
                .find(|u| u.account_id.as_ref() == account_id)
                .map(LiveUserEntry::to_view)
        }
    }

    /// Retrieves full user credential for high-privilege admin API (multi-user only).
    #[must_use]
    pub fn get_user_credential(
        &self,
        account_id: &str,
    ) -> Option<(ShadowsocksUserView, Zeroizing<String>)> {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !g.is_multi_user || g.is_relay {
            return None;
        }
        g.users
            .iter()
            .find(|u| u.account_id.as_ref() == account_id)
            .and_then(|u| {
                u.raw_password
                    .as_ref()
                    .map(|pw| (u.to_view(), Zeroizing::new(pw.to_string())))
            })
    }

    /// Dynamically adds a user on `Ss2022MultiUser` or `LegacyMultiUser` inbounds.
    ///
    /// # Errors
    /// Returns a sanitized validation error if single-user/relay, duplicate, malformed, or full.
    pub fn add_user(
        &self,
        req: &ApiUserCreateRequest,
        policy_plan: &NativeConnectionPolicyPlan,
    ) -> Result<(ShadowsocksUserView, Vec<String>), String> {
        if req.uuid.is_some() || req.username.is_some() || req.flow.is_some() {
            return Err(
                "Shadowsocks inbound user requires 'password' and does not accept uuid, username, or flow"
                    .to_owned(),
            );
        }
        let Some(password) = req.password.as_deref() else {
            return Err("missing required field 'password'".to_owned());
        };
        if let Some(policy) = req.policy.as_deref()
            && !policy.is_empty()
            && policy_plan.profile(policy).is_none()
        {
            return Err(format!("unknown connectionPolicy profile '{policy}'"));
        }
        let mut guard = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.is_multi_user {
            return Err("Shadowsocks live user API requires multi-user mode (SS-2022 AES serverPassword+users[] or allowLegacyMultiUser: true)".to_owned());
        }
        if guard.users.len() >= MAX_SHADOWSOCKS_LIVE_ACCOUNTS {
            return Err("Shadowsocks live user capacity reached".to_owned());
        }
        let existing_keys: Vec<Vec<u8>> =
            guard.users.iter().map(|u| u.master_key.to_vec()).collect();
        let validated = validate_shadowsocks_live_user(
            self.inner.method,
            true,
            &ShadowsocksLiveUserInput {
                password,
                name: req.name.as_deref().unwrap_or(""),
                enabled: req.enabled,
                not_before_unix_ms: req.not_before_unix_ms,
                expires_at_unix_ms: req.expires_at_unix_ms,
                policy: req.policy.as_deref(),
            },
            &existing_keys,
        )?;
        let entry = LiveUserEntry {
            master_key: validated.master_key,
            raw_password: Some(validated.raw_password),
            eih_id: validated.eih_id,
            account_id: validated.account_id,
            name: validated.name,
            control: validated.control,
            cancel: CancellationToken::new(),
        };
        let view = entry.to_view();
        guard.users.push(entry);
        guard.rebuild_indexes();
        let mut warnings = Vec::new();
        if self.inner.method.is_legacy_aead() && guard.users.len() > 64 {
            warnings.push(format!(
                "high severity: legacy AEAD multi-user inbound reached {} accounts (> 64)",
                guard.users.len()
            ));
        }
        Ok((view, warnings))
    }

    /// Patches one multi-user Shadowsocks account (`accountId`).
    ///
    /// # Errors
    /// Returns `ShadowsocksPatchError::NotFound` if `account_id` does not match any live user,
    /// or `ShadowsocksPatchError::Validation` if the inbound is not multi-user or any patched
    /// field fails validation.
    #[allow(
        clippy::type_complexity,
        reason = "public live-user patch signature returns (view, revoked_account_id, warnings) tuple matching Trojan/VMess APIs"
    )]
    pub fn patch_user(
        &self,
        account_id: &str,
        req: &ApiUserPatchRequest,
        policy_plan: &NativeConnectionPolicyPlan,
        now_unix_ms: i64,
    ) -> Result<(ShadowsocksUserView, Option<Box<str>>, Vec<String>), ShadowsocksPatchError> {
        if req.flow.is_some() {
            return Err(ShadowsocksPatchError::Validation(
                "Shadowsocks does not accept flow".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.is_multi_user {
            return Err(ShadowsocksPatchError::Validation(
                "Shadowsocks live user patch requires multi-user mode".to_owned(),
            ));
        }
        let idx = guard
            .users
            .iter()
            .position(|u| u.account_id.as_ref() == account_id)
            .ok_or(ShadowsocksPatchError::NotFound)?;

        let existing_keys: Vec<Vec<u8>> =
            guard.users.iter().map(|u| u.master_key.to_vec()).collect();
        let current = guard.users.get(idx).ok_or(ShadowsocksPatchError::NotFound)?;
        let self_key = current.master_key.clone();
        let old_account_id = current.account_id.clone();
        let old_control = current.control.clone();
        let old_name = current.name.clone();

        let next_name = match req.name.as_deref() {
            Some(n) => {
                if n.contains('\0') {
                    return Err(ShadowsocksPatchError::Validation(
                        "Shadowsocks user name cannot contain NUL bytes".to_owned(),
                    ));
                }
                Box::from(n)
            }
            None => old_name,
        };

        let mut key_changed = false;
        let mut next_key = None;
        if let Some(raw_pw) = req.password.as_deref() {
            let (new_key, new_eih, new_aid) = validate_shadowsocks_live_password(
                self.inner.method,
                raw_pw,
                Some(&self_key),
                &existing_keys,
            )
            .map_err(ShadowsocksPatchError::Validation)?;
            key_changed = new_key.as_slice() != self_key.as_slice();
            next_key = Some((
                new_key,
                new_eih,
                new_aid,
                Zeroizing::new(Box::<str>::from(raw_pw.as_str())),
            ));
        }

        let next_control = apply_control_patch(&old_control, req, policy_plan)?;
        let was_active = old_control.is_active_at(now_unix_ms);
        let is_now_active = next_control.is_active_at(now_unix_ms);
        let entry = guard
            .users
            .get_mut(idx)
            .ok_or(ShadowsocksPatchError::NotFound)?;
        entry.name = next_name;
        entry.control = next_control;
        if let Some((k, eih, aid, raw_pw)) = next_key {
            entry.master_key = k;
            entry.raw_password = Some(raw_pw);
            entry.eih_id = eih;
            entry.account_id = aid;
        }
        let should_kick = (was_active && !is_now_active) || key_changed || entry.control.policy != old_control.policy;
        if should_kick {
            entry.cancel.cancel();
            entry.cancel = CancellationToken::new();
        }
        let view = entry.to_view();
        guard.rebuild_indexes();
        Ok((view, should_kick.then_some(old_account_id), Vec::new()))
    }

    /// Removes one live multi-user Shadowsocks user by `accountId`.
    ///
    /// # Errors
    /// Returns `ShadowsocksPatchError::Validation` if the inbound is not multi-user, or
    /// `ShadowsocksPatchError::NotFound` if `account_id` does not exist.
    pub fn remove_user(&self, account_id: &str) -> Result<Box<str>, ShadowsocksPatchError> {
        let mut guard = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.is_multi_user {
            return Err(ShadowsocksPatchError::Validation(
                "Shadowsocks live user delete requires multi-user mode".to_owned(),
            ));
        }
        let idx = guard
            .users
            .iter()
            .position(|u| u.account_id.as_ref() == account_id)
            .ok_or(ShadowsocksPatchError::NotFound)?;
        let removed = guard.users.remove(idx);
        removed.cancel.cancel();
        guard.rebuild_indexes();
        Ok(removed.account_id)
    }

    /// Cancels all active sessions associated with canonical `account_id`.
    #[must_use]
    pub fn kick_account(&self, account_id: &str) -> usize {
        let mut guard = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut kicked = 0usize;
        for entry in &mut guard.users {
            if entry.account_id.as_ref() == account_id {
                let prev = std::mem::replace(&mut entry.cancel, CancellationToken::new());
                prev.cancel();
                kicked += 1;
            }
        }
        for entry in &mut guard.relays {
            if entry.account_id.as_ref() == account_id {
                let prev = std::mem::replace(&mut entry.cancel, CancellationToken::new());
                prev.cancel();
                kicked += 1;
            }
        }
        kicked
    }

    /// Returns a redacted snapshot keyed by `accountId` for reload-diff reporting.
    #[must_use]
    pub fn snapshot_digest_map(
        &self,
    ) -> BTreeMap<Box<str>, (Box<str>, [u8; 32], NativeAccountControl)> {
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = BTreeMap::new();
        if g.is_relay {
            for r in &g.relays {
                let d = digest(&SHA256, &r.next_psk);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(d.as_ref());
                out.insert(
                    r.account_id.clone(),
                    (r.name.clone(), hash, r.control.clone()),
                );
            }
        } else {
            for u in &g.users {
                let d = digest(&SHA256, &u.master_key);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(d.as_ref());
                out.insert(
                    u.account_id.clone(),
                    (u.name.clone(), hash, u.control.clone()),
                );
            }
        }
        out
    }
}

impl ServerEihLookup for ShadowsocksInboundRuntime {
    fn lookup_user(&self, eih: &[u8; 16]) -> Option<(Box<str>, Zeroizing<Vec<u8>>)> {
        let now = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = *g.eih_index.get(eih)?;
        let u = g.users.get(idx)?;
        if u.control.is_active_at(now) {
            Some((u.account_id.clone(), u.master_key.clone()))
        } else {
            None
        }
    }
}

impl ServerRelayLookup for ShadowsocksInboundRuntime {
    fn lookup_destination(
        &self,
        eih: &[u8; 16],
    ) -> Option<(Box<str>, Box<str>, Zeroizing<Vec<u8>>, AddressPlan, u16)> {
        let now = self.now_unix_ms();
        let g = self
            .inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = *g.relay_eih_index.get(eih)?;
        let r = g.relays.get(idx)?;
        if r.control.is_active_at(now) {
            Some((
                r.account_id.clone(),
                r.name.clone(),
                r.next_psk.clone(),
                r.address.clone(),
                r.port,
            ))
        } else {
            None
        }
    }
}

fn build_initial_mutable_state(plan: &NativeShadowsocksInboundPlan) -> MutableState {
    let mut users = Vec::new();
    let mut relays = Vec::new();
    let mut server_psk = None;
    let mut is_multi_user = false;
    let mut is_relay = false;

    match plan.mode() {
        NativeShadowsocksInboundMode::SingleUser {
            master_key,
            account_id,
        } => {
            users.push(LiveUserEntry {
                master_key: master_key.clone(),
                raw_password: None,
                eih_id: None,
                account_id: account_id.clone(),
                name: Box::from(""),
                control: NativeAccountControl::default(),
                cancel: CancellationToken::new(),
            });
        }
        NativeShadowsocksInboundMode::Ss2022MultiUser {
            server_psk: spk,
            users: list,
        } => {
            is_multi_user = true;
            server_psk = Some(spk.clone());
            for u in list {
                users.push(LiveUserEntry {
                    master_key: Zeroizing::new(u.master_key().to_vec()),
                    raw_password: Some(Zeroizing::new(Box::from(u.raw_password()))),
                    eih_id: u.eih_id(),
                    account_id: Box::from(u.account_id()),
                    name: Box::from(u.name()),
                    control: u.control().clone(),
                    cancel: CancellationToken::new(),
                });
            }
        }
        NativeShadowsocksInboundMode::LegacyMultiUser { users: list } => {
            is_multi_user = true;
            for u in list {
                users.push(LiveUserEntry {
                    master_key: Zeroizing::new(u.master_key().to_vec()),
                    raw_password: Some(Zeroizing::new(Box::from(u.raw_password()))),
                    eih_id: None,
                    account_id: Box::from(u.account_id()),
                    name: Box::from(u.name()),
                    control: u.control().clone(),
                    cancel: CancellationToken::new(),
                });
            }
        }
        NativeShadowsocksInboundMode::Ss2022Relay {
            server_psk: spk,
            destinations,
        } => {
            is_relay = true;
            server_psk = Some(spk.clone());
            for d in destinations {
                relays.push(RelayDestEntry {
                    account_id: Box::from(d.account_id()),
                    name: Box::from(d.name()),
                    next_psk: Zeroizing::new(d.next_psk().to_vec()),
                    eih_id: *d.eih_id(),
                    address: d.address().clone(),
                    port: d.port(),
                    control: d.control().clone(),
                    cancel: CancellationToken::new(),
                });
            }
        }
    }

    let mut mutable = MutableState {
        is_multi_user,
        is_relay,
        server_psk,
        users,
        eih_index: HashMap::new(),
        relays,
        relay_eih_index: HashMap::new(),
    };
    mutable.rebuild_indexes();
    mutable
}

fn apply_control_patch(
    old_control: &NativeAccountControl,
    req: &ApiUserPatchRequest,
    policy_plan: &NativeConnectionPolicyPlan,
) -> Result<NativeAccountControl, ShadowsocksPatchError> {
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
        return Err(ShadowsocksPatchError::Validation(
            "expiresAt must be strictly greater than notBefore".to_owned(),
        ));
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(p) => {
            if !p.is_empty() && policy_plan.profile(p).is_none() {
                return Err(ShadowsocksPatchError::Validation(format!(
                    "unknown connectionPolicy profile '{p}'"
                )));
            }
            next_control.policy = (!p.is_empty()).then(|| Box::from(p.as_str()));
        }
    }
    Ok(next_control)
}

#[cfg(test)]
#[path = "unit_tests/shadowsocks_policy_revoke_tests.rs"]
mod shadowsocks_policy_revoke_tests;
