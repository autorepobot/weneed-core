// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use weneed_routing_core::{InboundIdentity, InboundProtocol};
use zeroize::Zeroizing;

use crate::native::{NativeAccountControl, SourceList, sha256_bytes};

pub(crate) const MAX_SOCKS_ACCOUNTS: usize = 1_024;
const MAX_SOCKS_CREDENTIAL_BYTES: usize = u8::MAX as usize;

/// Authentication method admitted by a SOCKS / proxy inbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksAuthPlan {
    /// RFC 1928 no-authentication method.
    NoAuth,
    /// RFC 1929 username/password or HTTP Basic authentication.
    Password,
}

/// Reply timing policy for proxy `CONNECT` requests (`L709-716`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConnectReplyMode {
    /// Send proxy `CONNECT` reply only after route resolution + target/carrier readiness (or sniff/sing-uot exception).
    #[default]
    OnDial,
    /// Pre-check static `reject` / `drop` routes before emitting early `CONNECT` success before dialing completes.
    OnRoute,
}

/// Proxy protocol owning a live [`ProxyUserStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyProtocolKind {
    Http,
    Socks,
    Mixed,
}

impl ProxyProtocolKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks => "socks",
            Self::Mixed => "mixed",
        }
    }
}

/// SOCKS versions accepted by one listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SocksVersions {
    /// Accepts SOCKS4 IPv4 CONNECT.
    pub v4: bool,
    /// Accepts `SOCKS4a` IPv4 or domain CONNECT.
    pub v4a: bool,
    /// Accepts SOCKS5 negotiation.
    pub v5: bool,
}

impl SocksVersions {
    const V5: Self = Self {
        v4: false,
        v4a: false,
        v5: true,
    };

    /// `SOCKS4a` includes both IPv4 literals and the domain extension.
    #[must_use]
    pub const fn accepts_v4(self, domain_extension: bool) -> bool {
        self.v4a || (self.v4 && !domain_extension)
    }
}

/// Matched SOCKS / HTTP / Mixed account identity and policy/validity metadata without secrets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocksAuthenticatedAccount {
    pub username: Box<str>,
    pub control: NativeAccountControl,
}

/// Redacted view of one configured HTTP / SOCKS / Mixed account for management API reads (`L04-03`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyUserView {
    pub account_id: Box<str>,
    pub username: Box<str>,
    pub has_password: bool,
    pub control: NativeAccountControl,
}

/// Result of patching an existing live proxy account via management API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyAccountMutationOutcome {
    pub view: ProxyUserView,
    pub revoke_sessions: bool,
}

/// Result of deleting an existing live proxy account via management API (`L14-02`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyAccountDeleteOutcome {
    pub account_id: Box<str>,
    pub remaining_users: usize,
    pub became_anonymous: bool,
}

/// Error returned when mutating a live [`ProxyUserStore`] through the management API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyAccountError {
    NotFound,
    Validation(String),
}

struct SocksAccountPlan {
    username: Zeroizing<Vec<u8>>,
    password: Zeroizing<Vec<u8>>,
    control: NativeAccountControl,
}

impl fmt::Debug for SocksAccountPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksAccountPlan")
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("control", &self.control)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
struct InitialProxyAccountDigest {
    password_sha256: [u8; 32],
    has_password: bool,
    control: NativeAccountControl,
}

struct ProxyUserState {
    protocol: ProxyProtocolKind,
    versions: SocksVersions,
    auth_required: bool,
    accounts: Vec<SocksAccountPlan>,
    initial_auth_required: bool,
    initial_snapshot: BTreeMap<Box<str>, InitialProxyAccountDigest>,
}

/// Thread-safe live credential store backing `http`, `socks`, and `mixed` inbounds.
pub struct ProxyUserStore {
    state: RwLock<ProxyUserState>,
}

impl fmt::Debug for ProxyUserStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        formatter
            .debug_struct("ProxyUserStore")
            .field("protocol", &guard.protocol)
            .field("auth_required", &guard.auth_required)
            .field("versions", &guard.versions)
            .field("account_count", &guard.accounts.len())
            .finish()
    }
}

type ProxyAccountSeed = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, NativeAccountControl);

/// Diff summary `(changed, added, removed, modified)` returned by [`ProxyUserStore::diff_from_initial`].
pub type ProxyUserDiff = (bool, Vec<Box<str>>, Vec<Box<str>>, Vec<Box<str>>);

/// Redacted account digest snapshot returned by [`ProxyUserStore::redacted_digests`].
pub type RedactedProxyDigests = (
    bool,
    BTreeMap<Box<str>, (Box<str>, [u8; 32], NativeAccountControl)>,
);

impl ProxyUserStore {
    pub(crate) fn new(
        protocol: ProxyProtocolKind,
        versions: SocksVersions,
        auth_required: bool,
        accounts: Vec<ProxyAccountSeed>,
        record_initial: bool,
    ) -> Self {
        let mut entries = Vec::with_capacity(accounts.len());
        let mut initial_snapshot = BTreeMap::new();
        for (username, password, control) in accounts {
            if record_initial && let Ok(uname) = std::str::from_utf8(&username) {
                initial_snapshot.insert(
                    Box::from(uname),
                    InitialProxyAccountDigest {
                        password_sha256: sha256_bytes(&password),
                        has_password: !password.is_empty(),
                        control: control.clone(),
                    },
                );
            }
            entries.push(SocksAccountPlan {
                username,
                password,
                control,
            });
        }
        Self {
            state: RwLock::new(ProxyUserState {
                protocol,
                versions,
                auth_required,
                accounts: entries,
                initial_auth_required: auth_required,
                initial_snapshot,
            }),
        }
    }

    pub(crate) fn set_versions(&self, versions: SocksVersions) {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .versions = versions;
    }

    #[must_use]
    pub fn protocol(&self) -> ProxyProtocolKind {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .protocol
    }

    #[must_use]
    pub fn versions(&self) -> SocksVersions {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .versions
    }

    #[must_use]
    pub fn auth_required(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .auth_required
    }

    #[must_use]
    pub fn auth_plan(&self) -> SocksAuthPlan {
        if self.auth_required() {
            SocksAuthPlan::Password
        } else {
            SocksAuthPlan::NoAuth
        }
    }

    #[must_use]
    pub fn enabled_account_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accounts
            .iter()
            .filter(|acc| acc.control.enabled)
            .count()
    }

    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accounts
            .len()
    }

    #[must_use]
    pub fn authenticate_socks_at(
        &self,
        username: &[u8],
        password: &[u8],
        now_unix_ms: i64,
    ) -> Option<SocksAuthenticatedAccount> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.auth_required {
            return None;
        }
        let mut matched_index: Option<usize> = None;
        for (idx, account) in guard.accounts.iter().enumerate() {
            let username_matches = fixed_bound_eq(&account.username, username);
            let password_matches = fixed_bound_eq(&account.password, password);
            if username_matches && password_matches && account.control.is_active_at(now_unix_ms) {
                matched_index = Some(idx);
            }
        }
        let account = guard.accounts.get(matched_index?)?;
        let uname = std::str::from_utf8(&account.username).ok()?.into();
        Some(SocksAuthenticatedAccount {
            username: uname,
            control: account.control.clone(),
        })
    }

    /// Constant-time raw UTF-8 HTTP Basic authentication (`L03-01`).
    /// Never matches SOCKS4 empty-password accounts (`account.password.is_empty()`).
    #[must_use]
    pub fn authenticate_http_basic_at(
        &self,
        username: &str,
        password: &str,
        now_unix_ms: i64,
    ) -> Option<SocksAuthenticatedAccount> {
        if username.is_empty()
            || password.is_empty()
            || username.contains(':')
            || username.bytes().any(is_ascii_control)
            || password.bytes().any(is_ascii_control)
        {
            return None;
        }
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.auth_required {
            return None;
        }
        let mut matched_index: Option<usize> = None;
        for (idx, account) in guard.accounts.iter().enumerate() {
            let non_empty_pass = !account.password.is_empty();
            let username_matches = constant_time_slice_eq(&account.username, username.as_bytes());
            let password_matches = constant_time_slice_eq(&account.password, password.as_bytes());
            if non_empty_pass
                && username_matches
                && password_matches
                && account.control.is_active_at(now_unix_ms)
            {
                matched_index = Some(idx);
            }
        }
        let account = guard.accounts.get(matched_index?)?;
        let uname = std::str::from_utf8(&account.username).ok()?.into();
        Some(SocksAuthenticatedAccount {
            username: uname,
            control: account.control.clone(),
        })
    }

    #[must_use]
    pub fn account_control(&self, username: &str) -> Option<NativeAccountControl> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .accounts
            .iter()
            .find(|acc| acc.username.as_slice() == username.as_bytes())
            .map(|acc| acc.control.clone())
    }

    /// Lists all configured/live accounts without exposing passwords (`L04-03`).
    #[must_use]
    pub fn list_users(&self) -> Vec<ProxyUserView> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        guard
            .accounts
            .iter()
            .filter_map(|acc| {
                let uname = std::str::from_utf8(&acc.username).ok()?;
                Some(ProxyUserView {
                    account_id: format!("{prefix}:{uname}").into_boxed_str(),
                    username: Box::from(uname),
                    has_password: !acc.password.is_empty(),
                    control: acc.control.clone(),
                })
            })
            .collect()
    }

    /// Looks up one user by canonical `<protocol>:<username>` or bare `<username>` (`L04-03`).
    #[must_use]
    pub fn get_user(&self, id_or_username: &str) -> Option<ProxyUserView> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        let idx = find_proxy_user_index(&guard.accounts, prefix, id_or_username)?;
        let acc = guard.accounts.get(idx)?;
        let uname = std::str::from_utf8(&acc.username).ok()?;
        Some(ProxyUserView {
            account_id: format!("{prefix}:{uname}").into_boxed_str(),
            username: Box::from(uname),
            has_password: !acc.password.is_empty(),
            control: acc.control.clone(),
        })
    }

    /// Adds a new user dynamically via `POST /api/v1/inbounds/{tag}/users` (`L14-01`).
    ///
    /// # Errors
    /// Enforces all startup username uniqueness, RFC 7617 / RFC 1929 / SOCKS4 byte limits,
    /// `versions` reachability (`L706` ③), and capacity bounds.
    pub fn add_user(
        &self,
        mut username: Zeroizing<String>,
        mut password: Zeroizing<String>,
        control: NativeAccountControl,
    ) -> Result<ProxyUserView, ProxyAccountError> {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.accounts.len() >= MAX_SOCKS_ACCOUNTS {
            return Err(ProxyAccountError::Validation(
                "account count exceeds runtime limit (1024)".to_owned(),
            ));
        }
        validate_proxy_credentials_for_store(guard.protocol, guard.versions, &username, &password)?;
        if guard
            .accounts
            .iter()
            .any(|existing| existing.username.as_slice() == username.as_bytes())
        {
            return Err(ProxyAccountError::Validation(format!(
                "duplicate username '{}'",
                username.as_str()
            )));
        }
        if guard.protocol == ProxyProtocolKind::Mixed
            && password.is_empty()
            && !guard.accounts.iter().any(|acc| !acc.password.is_empty())
        {
            return Err(ProxyAccountError::Validation(
                "mixed inbound with users requires at least one non-empty-password account for HTTP Basic auth".to_owned(),
            ));
        }
        let prefix = guard.protocol.as_str();
        let account_id = format!("{prefix}:{}", username.as_str()).into_boxed_str();
        let uname_box = Box::from(username.as_str());
        let has_password = !password.is_empty();
        let username_bytes = Zeroizing::new(std::mem::take(&mut *username).into_bytes());
        let password_bytes = Zeroizing::new(std::mem::take(&mut *password).into_bytes());
        drop(username);
        drop(password);
        guard.auth_required = true;
        guard.accounts.push(SocksAccountPlan {
            username: username_bytes,
            password: password_bytes,
            control: control.clone(),
        });
        Ok(ProxyUserView {
            account_id,
            username: uname_box,
            has_password,
            control,
        })
    }

    /// Patches an existing user's password or policy/validity fields via `PATCH /users/{id}` (`L14-01`).
    ///
    /// # Errors
    /// Returns [`ProxyAccountError::NotFound`] or [`ProxyAccountError::Validation`].
    #[allow(
        clippy::too_many_arguments,
        reason = "public management API PATCH entry point mirrors optional credential and account-control patch fields"
    )]
    pub fn patch_user(
        &self,
        id_or_username: &str,
        new_password: Option<Zeroizing<String>>,
        enabled: Option<bool>,
        not_before: Option<Option<i64>>,
        expires_at: Option<Option<i64>>,
        policy: Option<Option<Box<str>>>,
        now_unix_ms: i64,
    ) -> Result<ProxyAccountMutationOutcome, ProxyAccountError> {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        let idx = find_proxy_user_index(&guard.accounts, prefix, id_or_username)
            .ok_or(ProxyAccountError::NotFound)?;

        let protocol = guard.protocol;
        let versions = guard.versions;
        let current_uname = {
            let account = guard.accounts.get(idx).ok_or(ProxyAccountError::NotFound)?;
            std::str::from_utf8(&account.username)
                .map_err(|_| ProxyAccountError::Validation("invalid UTF-8 username".to_owned()))?
                .to_owned()
        };

        let password_changed = if let Some(ref pw) = new_password {
            validate_proxy_credentials_for_store(protocol, versions, &current_uname, pw)?;
            if protocol == ProxyProtocolKind::Mixed && pw.is_empty() {
                let other_non_empty = guard
                    .accounts
                    .iter()
                    .enumerate()
                    .any(|(i, acc)| i != idx && !acc.password.is_empty());
                if !other_non_empty {
                    return Err(ProxyAccountError::Validation(
                        "mixed inbound with users requires at least one non-empty-password account for HTTP Basic auth".to_owned(),
                    ));
                }
            }
            guard
                .accounts
                .get(idx)
                .ok_or(ProxyAccountError::NotFound)?
                .password
                .as_slice()
                != pw.as_bytes()
        } else {
            false
        };

        let mut next_control = guard
            .accounts
            .get(idx)
            .ok_or(ProxyAccountError::NotFound)?
            .control
            .clone();
        if let Some(en) = enabled {
            next_control.enabled = en;
        }
        if let Some(nb) = not_before {
            next_control.not_before_unix_ms = nb;
        }
        if let Some(exp) = expires_at {
            next_control.expires_at_unix_ms = exp;
        }
        if let Some(pol) = policy {
            next_control.policy = pol;
        }
        if let (Some(nb), Some(exp)) = (
            next_control.not_before_unix_ms,
            next_control.expires_at_unix_ms,
        ) && exp <= nb
        {
            return Err(ProxyAccountError::Validation(
                "account expiresAt must be strictly after notBefore".to_owned(),
            ));
        }

        let account = guard
            .accounts
            .get_mut(idx)
            .ok_or(ProxyAccountError::NotFound)?;
        let was_active = account.control.is_active_at(now_unix_ms);
        let now_active = next_control.is_active_at(now_unix_ms);
        let policy_changed = next_control.policy != account.control.policy;

        if let Some(pw) = new_password {
            account.password = Zeroizing::new(pw.as_bytes().to_vec());
        }
        account.control = next_control.clone();

        let account_id = format!("{prefix}:{current_uname}").into_boxed_str();
        let has_password = !account.password.is_empty();
        let revoke_sessions = (was_active && !now_active) || password_changed || policy_changed;

        Ok(ProxyAccountMutationOutcome {
            view: ProxyUserView {
                account_id,
                username: Box::from(current_uname),
                has_password,
                control: next_control,
            },
            revoke_sessions,
        })
    }

    /// Deletes a live user while upholding `L14-02` (never silently degrading last-user deletion
    /// into an anonymous open proxy unless `allow_anonymous == true`).
    ///
    /// # Errors
    /// Returns [`ProxyAccountError::NotFound`] or [`ProxyAccountError::Validation`].
    pub fn delete_user(
        &self,
        id_or_username: &str,
        allow_anonymous: bool,
    ) -> Result<ProxyAccountDeleteOutcome, ProxyAccountError> {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        let idx = find_proxy_user_index(&guard.accounts, prefix, id_or_username)
            .ok_or(ProxyAccountError::NotFound)?;

        if guard.protocol == ProxyProtocolKind::Mixed && guard.accounts.len() > 1 {
            let remaining_has_http_pw = guard
                .accounts
                .iter()
                .enumerate()
                .any(|(i, acc)| i != idx && !acc.password.is_empty());
            if !remaining_has_http_pw {
                return Err(ProxyAccountError::Validation(
                    "mixed inbound with remaining users requires at least one non-empty-password account for HTTP Basic auth".to_owned(),
                ));
            }
        }

        let removed = guard.accounts.remove(idx);
        let uname = String::from_utf8_lossy(&removed.username);
        let account_id = format!("{prefix}:{uname}").into_boxed_str();
        let remaining_users = guard.accounts.len();
        let mut became_anonymous = false;
        if remaining_users == 0 && allow_anonymous && guard.auth_required {
            guard.auth_required = false;
            became_anonymous = true;
        }
        // Note: if remaining_users == 0 && !allow_anonymous, auth_required stays TRUE (L14-02)!
        Ok(ProxyAccountDeleteOutcome {
            account_id,
            remaining_users,
            became_anonymous,
        })
    }

    /// Explicitly switches authentication gate (`L14-02`).
    ///
    /// # Errors
    /// Rejects disabling auth without `allow_anonymous: true` or while users still exist.
    pub fn set_auth_mode(
        &self,
        auth_required: bool,
        allow_anonymous: bool,
    ) -> Result<bool, ProxyAccountError> {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if auth_required {
            guard.auth_required = true;
            Ok(true)
        } else {
            if !allow_anonymous {
                return Err(ProxyAccountError::Validation(
                    "disabling inbound authentication requires allowAnonymous: true".to_owned(),
                ));
            }
            if !guard.accounts.is_empty() {
                return Err(ProxyAccountError::Validation(
                    "cannot switch inbound to anonymous while accounts still exist; delete all users first".to_owned(),
                ));
            }
            guard.auth_required = false;
            Ok(false)
        }
    }

    /// Computes redacted `<protocol>:<username>` diff between the live store and its startup
    /// declarative snapshot (`L14-01` signal reload warning).
    #[must_use]
    pub fn diff_from_initial(&self) -> ProxyUserDiff {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        let mut live_map: BTreeMap<&str, &SocksAccountPlan> = BTreeMap::new();
        for acc in &guard.accounts {
            if let Ok(uname) = std::str::from_utf8(&acc.username) {
                live_map.insert(uname, acc);
            }
        }
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();
        for (uname, init) in &guard.initial_snapshot {
            match live_map.get(uname.as_ref()) {
                None => removed.push(format!("{prefix}:{uname}").into_boxed_str()),
                Some(live) => {
                    let cur = InitialProxyAccountDigest {
                        password_sha256: sha256_bytes(&live.password),
                        has_password: !live.password.is_empty(),
                        control: live.control.clone(),
                    };
                    if &cur != init {
                        modified.push(format!("{prefix}:{uname}").into_boxed_str());
                    }
                }
            }
        }
        for uname in live_map.keys() {
            if !guard.initial_snapshot.contains_key(*uname) {
                added.push(format!("{prefix}:{uname}").into_boxed_str());
            }
        }
        let auth_changed = guard.auth_required != guard.initial_auth_required;
        let changed = auth_changed || !added.is_empty() || !removed.is_empty() || !modified.is_empty();
        (changed, added, removed, modified)
    }

    /// Exports redacted live account digests (`<protocol>:<username> -> (username, password_sha256, control)`)
    /// for computing `L14-01` signal-reload diffs without exposing raw passwords.
    #[must_use]
    pub fn redacted_digests(&self) -> RedactedProxyDigests {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = guard.protocol.as_str();
        let mut out = BTreeMap::new();
        for acc in &guard.accounts {
            if let Ok(uname) = std::str::from_utf8(&acc.username) {
                let id: Box<str> = format!("{prefix}:{uname}").into_boxed_str();
                out.insert(
                    id,
                    (
                        Box::from(uname),
                        sha256_bytes(&acc.password),
                        acc.control.clone(),
                    ),
                );
            }
        }
        (guard.auth_required, out)
    }
}

fn find_proxy_user_index(
    accounts: &[SocksAccountPlan],
    prefix: &str,
    id_or_username: &str,
) -> Option<usize> {
    let prefix_colon = format!("{prefix}:");
    if let Some(idx) = accounts.iter().position(|acc| {
        std::str::from_utf8(&acc.username)
            .is_ok_and(|uname| format!("{prefix}:{uname}") == id_or_username)
    }) {
        return Some(idx);
    }
    if !id_or_username.starts_with(&prefix_colon) {
        return accounts
            .iter()
            .position(|acc| acc.username.as_slice() == id_or_username.as_bytes());
    }
    None
}

pub(crate) const fn is_ascii_control(byte: u8) -> bool {
    byte <= 0x1f || byte == 0x7f
}

pub(crate) fn validate_proxy_credentials_for_store(
    protocol: ProxyProtocolKind,
    versions: SocksVersions,
    username: &str,
    password: &str,
) -> Result<(), ProxyAccountError> {
    if username.is_empty() {
        return Err(ProxyAccountError::Validation(
            "username must be non-empty".to_owned(),
        ));
    }
    match protocol {
        ProxyProtocolKind::Http => {
            if password.is_empty() {
                return Err(ProxyAccountError::Validation(
                    "HTTP inbound users require a non-empty password".to_owned(),
                ));
            }
            if username.contains(':') {
                return Err(ProxyAccountError::Validation(
                    "HTTP Basic usernames cannot contain ':'".to_owned(),
                ));
            }
            if username.bytes().any(is_ascii_control) || password.bytes().any(is_ascii_control) {
                return Err(ProxyAccountError::Validation(
                    "HTTP Basic credentials cannot contain ASCII control characters".to_owned(),
                ));
            }
        }
        ProxyProtocolKind::Socks => {
            if username.len() > MAX_SOCKS_CREDENTIAL_BYTES
                || password.len() > MAX_SOCKS_CREDENTIAL_BYTES
            {
                return Err(ProxyAccountError::Validation(
                    "SOCKS credentials must fit in 255 UTF-8 bytes".to_owned(),
                ));
            }
            if password.is_empty() {
                if !versions.v4 && !versions.v4a {
                    return Err(ProxyAccountError::Validation(
                        "empty-password SOCKS accounts require versions 4 or 4a".to_owned(),
                    ));
                }
                if username.as_bytes().contains(&0) {
                    return Err(ProxyAccountError::Validation(
                        "SOCKS4 user IDs cannot contain NUL".to_owned(),
                    ));
                }
            } else if !versions.v5 {
                return Err(ProxyAccountError::Validation(
                    "non-empty-password SOCKS accounts require version 5".to_owned(),
                ));
            }
        }
        ProxyProtocolKind::Mixed => {
            if password.is_empty() {
                if !versions.v4 && !versions.v4a {
                    return Err(ProxyAccountError::Validation(
                        "empty-password mixed accounts require SOCKS versions 4 or 4a".to_owned(),
                    ));
                }
                if username.len() > MAX_SOCKS_CREDENTIAL_BYTES || username.as_bytes().contains(&0) {
                    return Err(ProxyAccountError::Validation(
                        "SOCKS4 user IDs must be 1..=255 bytes without NUL".to_owned(),
                    ));
                }
            } else {
                if username.contains(':') {
                    return Err(ProxyAccountError::Validation(
                        "HTTP Basic usernames cannot contain ':'".to_owned(),
                    ));
                }
                if username.bytes().any(is_ascii_control) || password.bytes().any(is_ascii_control) {
                    return Err(ProxyAccountError::Validation(
                        "HTTP Basic credentials cannot contain ASCII control characters"
                            .to_owned(),
                    ));
                }
                if versions.v5
                    && (username.len() > MAX_SOCKS_CREDENTIAL_BYTES
                        || password.len() > MAX_SOCKS_CREDENTIAL_BYTES)
                {
                    return Err(ProxyAccountError::Validation(
                        "SOCKS5 credentials must fit in 255 UTF-8 bytes".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validated SOCKS / Mixed `settings.bind` passive listener settings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SocksBindPlan {
    pub enabled: bool,
    pub listen_address: Option<IpAddr>,
    pub advertise_address: Option<IpAddr>,
    pub port_ranges: Box<[(u16, u16)]>,
    pub allow_any_peer: bool,
}

/// Validated settings for one SOCKS / Mixed SOCKS inbound.
#[derive(Clone)]
pub struct SocksInboundPlan {
    store: Arc<ProxyUserStore>,
    auth_exemptions: Option<Arc<SourceList>>,
    connect_reply: ConnectReplyMode,
    bind: SocksBindPlan,
    udp_relay: bool,
    udp_advertise_host: Option<crate::AddressPlan>,
    udp_port_ranges: Option<Arc<[(u16, u16)]>>,
    udp_nat: crate::NativeTunUdpNatPlan,
    inbound: Option<Arc<InboundIdentity>>,
}

impl SocksInboundPlan {
    pub(crate) fn no_auth_with_protocol(protocol: ProxyProtocolKind) -> Self {
        Self {
            store: Arc::new(ProxyUserStore::new(
                protocol,
                SocksVersions {
                    v4: true,
                    v4a: true,
                    v5: true,
                },
                false,
                Vec::new(),
                true,
            )),
            auth_exemptions: None,
            connect_reply: ConnectReplyMode::OnDial,
            bind: SocksBindPlan::default(),
            udp_relay: false,
            udp_advertise_host: None,
            udp_port_ranges: None,
            udp_nat: crate::NativeTunUdpNatPlan::default(),
            inbound: None,
        }
    }

    pub(crate) fn native_password_with_protocol(
        protocol: ProxyProtocolKind,
        users: Vec<(Zeroizing<String>, Zeroizing<String>, NativeAccountControl)>,
    ) -> Self {
        let accounts = users
            .into_iter()
            .map(|(username, password, control)| {
                (
                    Zeroizing::new(username.as_bytes().to_vec()),
                    Zeroizing::new(password.as_bytes().to_vec()),
                    control,
                )
            })
            .collect();
        Self {
            store: Arc::new(ProxyUserStore::new(
                protocol,
                SocksVersions::V5,
                true,
                accounts,
                true,
            )),
            auth_exemptions: None,
            connect_reply: ConnectReplyMode::OnDial,
            bind: SocksBindPlan::default(),
            udp_relay: false,
            udp_advertise_host: None,
            udp_port_ranges: None,
            udp_nat: crate::NativeTunUdpNatPlan::default(),
            inbound: None,
        }
    }

    pub(crate) fn with_versions(self, versions: SocksVersions) -> Self {
        self.store.set_versions(versions);
        self
    }

    pub(crate) fn with_auth_exemptions(mut self, exemptions: Option<SourceList>) -> Self {
        self.auth_exemptions = exemptions.map(Arc::new);
        self
    }

    pub(crate) const fn with_connect_reply(mut self, mode: ConnectReplyMode) -> Self {
        self.connect_reply = mode;
        self
    }

    pub(crate) fn with_bind(mut self, bind: SocksBindPlan) -> Self {
        self.bind = bind;
        self
    }

    pub(crate) const fn with_udp_relay(mut self, udp_relay: bool) -> Self {
        self.udp_relay = udp_relay;
        self
    }

    pub(crate) fn with_udp_advertise_host(
        mut self,
        host: Option<crate::AddressPlan>,
    ) -> Self {
        self.udp_advertise_host = host;
        self
    }

    pub(crate) fn with_udp_port_ranges(mut self, ranges: Option<Vec<(u16, u16)>>) -> Self {
        self.udp_port_ranges = ranges.map(Arc::from);
        self
    }

    pub(crate) const fn with_udp_nat(mut self, udp_nat: crate::NativeTunUdpNatPlan) -> Self {
        self.udp_nat = udp_nat;
        self
    }

    pub(crate) fn with_native_tag_and_protocol(
        mut self,
        tag: &str,
        protocol: InboundProtocol,
    ) -> Self {
        self.inbound = Some(Arc::new(InboundIdentity::new(tag, protocol)));
        self
    }

    /// Shared live credential store for runtime auth and `general.api` user mutations.
    #[must_use]
    pub const fn user_store(&self) -> &Arc<ProxyUserStore> {
        &self.store
    }

    /// Logical identity for requests admitted by this native SOCKS / Mixed plan.
    #[must_use]
    pub const fn inbound(&self) -> Option<&Arc<InboundIdentity>> {
        self.inbound.as_ref()
    }

    /// CONNECT reply timing policy (`onDial` vs `onRoute`).
    #[must_use]
    pub const fn connect_reply(&self) -> ConnectReplyMode {
        self.connect_reply
    }

    /// Validated `settings.bind` passive listener settings.
    #[must_use]
    pub const fn bind(&self) -> &SocksBindPlan {
        &self.bind
    }

    /// Whether SOCKS5 `UDP ASSOCIATE` / `sing-uot` UDP relay is enabled (`Spec L747`).
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    /// Optional explicit IP advertised in SOCKS5 `UDP ASSOCIATE` reply (`Spec L749`).
    /// Returns `None` when omitted or when a domain name is configured (use [`Self::udp_advertise_host`]).
    #[must_use]
    pub const fn udp_advertise_address(&self) -> Option<IpAddr> {
        match &self.udp_advertise_host {
            Some(crate::AddressPlan::Ip(ip)) => Some(*ip),
            Some(crate::AddressPlan::Domain(_)) | None => None,
        }
    }

    /// Optional explicit IP or domain name advertised in SOCKS5 `UDP ASSOCIATE` reply (`Spec L749`).
    #[must_use]
    pub const fn udp_advertise_host(&self) -> Option<&crate::AddressPlan> {
        self.udp_advertise_host.as_ref()
    }

    /// Optional port ranges for ephemeral SOCKS5 `UDP ASSOCIATE` sockets (`Spec L750`).
    #[must_use]
    pub fn udp_port_ranges(&self) -> Option<&[(u16, u16)]> {
        self.udp_port_ranges.as_deref()
    }

    /// Validated `settings.udpNat` UDP NAT mapping/filtering policy.
    #[must_use]
    pub const fn udp_nat(&self) -> crate::NativeTunUdpNatPlan {
        self.udp_nat
    }

    /// Tests the verified client address for an authentication exemption.
    #[must_use]
    pub fn skips_auth(&self, client: Option<IpAddr>) -> bool {
        self.auth_exemptions
            .as_ref()
            .is_some_and(|list| client.is_some_and(|ip| list.contains(ip)))
    }

    /// Returns the enabled listener versions.
    #[must_use]
    pub fn versions(&self) -> SocksVersions {
        self.store.versions()
    }

    /// Returns the currently active authentication method (`Password` vs `NoAuth`).
    #[must_use]
    pub fn auth(&self) -> SocksAuthPlan {
        self.store.auth_plan()
    }

    /// Returns the number of configured enabled password accounts.
    #[must_use]
    pub fn account_count(&self) -> usize {
        self.store.enabled_account_count()
    }

    /// Returns total live user entries (enabled or disabled).
    #[must_use]
    pub fn total_user_count(&self) -> usize {
        self.store.total_user_count()
    }

    /// Verifies one RFC 1929 / SOCKS4 credential pair at the supplied NTP-adjusted Unix timestamp.
    #[must_use]
    pub fn authenticate_at(
        &self,
        username: &[u8],
        password: &[u8],
        now_unix_ms: i64,
    ) -> Option<SocksAuthenticatedAccount> {
        self.store.authenticate_socks_at(username, password, now_unix_ms)
    }

    /// Look up account validity & policy metadata for an already-authenticated username.
    #[must_use]
    pub fn account_control(&self, username: &str) -> Option<NativeAccountControl> {
        self.store.account_control(username)
    }

    /// Verifies one RFC 1929 credential pair against the host clock without exposing plan secrets.
    #[must_use]
    pub fn verify_credentials(&self, username: &[u8], password: &[u8]) -> bool {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        self.authenticate_at(username, password, now_ms).is_some()
    }
}

impl fmt::Debug for SocksInboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksInboundPlan")
            .field("auth", &self.auth())
            .field("versions", &self.versions())
            .field("connect_reply", &self.connect_reply)
            .field("account_count", &self.total_user_count())
            .finish_non_exhaustive()
    }
}

fn fixed_bound_eq(expected: &[u8], supplied: &[u8]) -> bool {
    let mut difference = expected.len() ^ supplied.len();
    for index in 0..MAX_SOCKS_CREDENTIAL_BYTES {
        let left = expected.get(index).copied().unwrap_or_default();
        let right = supplied.get(index).copied().unwrap_or_default();
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

fn constant_time_slice_eq(expected: &[u8], supplied: &[u8]) -> bool {
    let da = sha256_bytes(expected);
    let db = sha256_bytes(supplied);
    let mut diff = expected.len() ^ supplied.len();
    for (&a, &b) in da.iter().zip(db.iter()) {
        diff |= usize::from(a ^ b);
    }
    diff == 0
}
