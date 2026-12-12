// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `protocol: "hysteriaRealm"` coordinator inbound parser and user store helpers.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::access_control::{self, SourceList};
use super::certificates::Certificates;
use super::connection_policy::{
    NativeAccountControl, NativeConnectionPolicyPlan, PolicyReferences, parse_account_control,
};
use super::hysteria2::validate_visible_header_secret;
use super::rules::RuleSets;
use super::security::parse_hysteria_realm_security;
use super::{
    empty_object, integer, invalid, required_string, sha256_bytes, take_array, take_object,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, RawTlsServerPlan, StreamPlan};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const DEFAULT_SESSION_TTL_SECS: u64 = 60;
const DEFAULT_MAX_PENDING_ATTEMPTS_PER_REALM: usize = 16;

/// Validates `realmId` against `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
///
/// # Errors
/// Returns [`ConfigError`] when `raw` does not match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
pub fn validate_realm_id(raw: &str, path: &str) -> Result<(), ConfigError> {
    let bytes = raw.as_bytes();
    let valid_chars = (1..=64).contains(&bytes.len())
        && bytes.split_first().is_some_and(|(first, tail)| {
            first.is_ascii_alphanumeric()
                && tail
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        });
    if !valid_chars {
        return Err(invalid(
            path,
            "realmId must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
        ));
    }
    Ok(())
}

/// Derives domain-separated non-credential Hysteria Realm `accountId` (`L04-03`):
/// `hysteriaRealm:<SHA256("weneed-account-id:hysteriaRealm:" + token)_hex_12>`.
#[must_use]
pub fn hysteria_realm_account_id(token: &str) -> Box<str> {
    let mut material = Zeroizing::new(Vec::with_capacity(32 + token.len()));
    material.extend_from_slice(b"weneed-account-id:hysteriaRealm:");
    material.extend_from_slice(token.as_bytes());
    let digest = sha256_bytes(&material);
    let mut out = String::with_capacity(14 + 12);
    out.push_str("hysteriaRealm:");
    for &b in digest.iter().take(6) {
        if let (Some(&hi), Some(&lo)) = (
            HEX_LOWER.get(usize::from(b >> 4)),
            HEX_LOWER.get(usize::from(b & 0x0f)),
        ) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out.into_boxed_str()
}

/// One validated `hysteriaRealm` coordinator user account.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeHysteriaRealmInboundUser {
    pub name: Box<str>,
    pub token: Zeroizing<Box<str>>,
    pub account_id: Box<str>,
    pub max_realms: u32,
    pub control: NativeAccountControl,
}

impl fmt::Debug for NativeHysteriaRealmInboundUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeHysteriaRealmInboundUser")
            .field("name", &self.name)
            .field("account_id", &self.account_id)
            .field("max_realms", &self.max_realms)
            .field("token", &"[REDACTED]")
            .field("control", &self.control)
            .finish()
    }
}

/// Live-CRUD input parameters validated for `hysteriaRealm` user creation.
#[derive(Clone, Copy)]
pub struct HysteriaRealmLiveUserInput<'a> {
    pub name: &'a str,
    pub token: &'a str,
    pub max_realms: u32,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<&'a str>,
}

/// Validated live `hysteriaRealm` user record produced by [`validate_hysteria_realm_live_user`].
#[derive(Clone, Eq, PartialEq)]
pub struct HysteriaRealmLiveUserValidated {
    pub name: Box<str>,
    pub token: Zeroizing<Box<str>>,
    pub account_id: Box<str>,
    pub max_realms: u32,
    pub control: NativeAccountControl,
}

/// Validates a live `hysteriaRealm` user token and enforces inbound-local uniqueness.
///
/// # Errors
/// Returns a client error string on whitespace/control bytes or duplicate token.
pub fn validate_hysteria_realm_live_token(
    raw: &str,
    self_account_id: Option<&str>,
    existing_account_ids: &[&str],
) -> Result<Box<str>, String> {
    if raw.is_empty() || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "token must be non-empty visible ASCII (0x21..=0x7E) without whitespace or control characters"
                .to_owned(),
        );
    }
    let account_id = hysteria_realm_account_id(raw);
    if self_account_id != Some(account_id.as_ref())
        && existing_account_ids
            .iter()
            .any(|id| *id == account_id.as_ref())
    {
        return Err("duplicate hysteriaRealm user token in inbound".to_owned());
    }
    Ok(account_id)
}

/// Validates live-created `hysteriaRealm` user fields against active connection policy and uniqueness.
///
/// # Errors
/// Returns a concise client error string if validation fails.
pub fn validate_hysteria_realm_live_user(
    input: HysteriaRealmLiveUserInput<'_>,
    connection_policy: &NativeConnectionPolicyPlan,
    existing_names: &[&str],
    existing_account_ids: &[&str],
) -> Result<HysteriaRealmLiveUserValidated, String> {
    if input.name.is_empty() || input.name.contains('\0') {
        return Err("hysteriaRealm user name must be non-empty without NUL bytes".to_owned());
    }
    if existing_names.contains(&input.name) {
        return Err("duplicate hysteriaRealm user name in inbound".to_owned());
    }
    let account_id =
        validate_hysteria_realm_live_token(input.token, None, existing_account_ids)?;
    if let (Some(nb), Some(exp)) = (input.not_before_unix_ms, input.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    if let Some(policy_name) = input.policy
        && (policy_name.is_empty() || connection_policy.profile(policy_name).is_none())
    {
        return Err(format!("unknown connectionPolicy profile '{policy_name}'"));
    }
    Ok(HysteriaRealmLiveUserValidated {
        name: input.name.into(),
        token: Zeroizing::new(input.token.into()),
        account_id,
        max_realms: input.max_realms,
        control: NativeAccountControl {
            enabled: input.enabled,
            not_before_unix_ms: input.not_before_unix_ms,
            expires_at_unix_ms: input.expires_at_unix_ms,
            policy: input.policy.map(Into::into),
        },
    })
}

/// Validated `protocol: "hysteriaRealm"` coordinator inbound plan.
#[derive(Clone, Debug)]
pub struct NativeHysteriaRealmInboundPlan {
    users: Box<[NativeHysteriaRealmInboundUser]>,
    session_ttl_secs: u64,
    max_pending_attempts_per_realm: usize,
    trusted_proxies: Option<Arc<SourceList>>,
    explicit_trusted_xff_unix_path: Option<Box<str>>,
    tls: Option<RawTlsServerPlan>,
    handshake_timeout_secs: Option<u64>,
    unix_listen: Option<(Box<str>, Option<u32>)>,
}

impl NativeHysteriaRealmInboundPlan {
    #[must_use]
    pub fn users(&self) -> &[NativeHysteriaRealmInboundUser] {
        &self.users
    }

    #[must_use]
    pub const fn session_ttl_secs(&self) -> u64 {
        self.session_ttl_secs
    }

    #[must_use]
    pub const fn max_pending_attempts_per_realm(&self) -> usize {
        self.max_pending_attempts_per_realm
    }

    #[must_use]
    pub fn is_trusted_proxy(&self, address: IpAddr) -> bool {
        self.trusted_proxies
            .as_ref()
            .is_some_and(|proxies| proxies.contains(address.to_canonical()))
    }

    #[must_use]
    pub fn trusts_unix_proxy(&self) -> bool {
        self.unix_listen
            .as_ref()
            .is_some_and(|(path, _)| !path.starts_with('@'))
            && self
                .trusted_proxies
                .as_ref()
                .is_some_and(|proxies| proxies.trusts_unix())
    }

    #[must_use]
    pub const fn tls(&self) -> Option<&RawTlsServerPlan> {
        self.tls.as_ref()
    }

    pub(super) fn clear_server_ktls(&mut self) -> bool {
        self.tls.as_mut().is_some_and(RawTlsServerPlan::clear_ktls)
    }

    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }

    #[must_use]
    pub fn unix_listen(&self) -> Option<(&str, Option<u32>)> {
        self.unix_listen
            .as_ref()
            .map(|(path, mode)| (&**path, *mode))
    }

    pub(super) fn explicit_trusted_xff_unix_path(&self) -> Option<&str> {
        self.explicit_trusted_xff_unix_path.as_deref()
    }

    pub(super) fn strip_unix_trust(&mut self) {
        if let Some(ref proxies) = self.trusted_proxies
            && proxies.trusts_unix()
        {
            self.trusted_proxies = proxies.strip_unix().map(Arc::new);
        }
    }

    pub(crate) fn with_unix_listen(mut self, unix: Option<(Box<str>, Option<u32>)>) -> Self {
        if unix.as_ref().is_some_and(|(path, _)| path.starts_with('@')) {
            self.strip_unix_trust();
        }
        self.unix_listen = unix;
        self
    }
}

/// Parses one native JSON `protocol: "hysteriaRealm"` coordinator inbound.
#[allow(
    clippy::too_many_lines,
    reason = "native hysteriaRealm inbound parser validates coordinator users, TLS, trusted XFF proxies, and policy references in one pass"
)]
pub(super) fn parse_inbound(
    object: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    rule_sets: &mut RuleSets,
    default_proxies: Option<&Arc<SourceList>>,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeHysteriaRealmInboundPlan, Option<StreamPlan>, Option<u64>), ConfigError> {
    for forbidden in ["transport", "multiplex", "detour"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "hysteriaRealm inbound does not accept transport, multiplex, or detour",
            ));
        }
    }

    let settings_path = object.field_path("settings");
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| empty_object(settings_path.clone()));
    if settings.get_exact("tls").is_some() {
        return Err(invalid(
            settings.field_path("tls"),
            "use inbound top-level security instead of settings.tls",
        ));
    }

    let users_path = settings.field_path("users");
    let explicit_users = settings.get_exact("users").is_some();
    let raw_users = take_array(&mut settings, "users")?;
    let mut users = Vec::with_capacity(raw_users.len());
    if raw_users.is_empty() {
        warnings.push(ConfigWarning {
            path: if explicit_users {
                users_path
            } else {
                settings_path.clone()
            },
            message: "hysteriaRealm inbound has no configured users; coordinator requests will fail with 401 until users are added via API".into(),
        });
    } else {
        let mut seen_names = HashSet::with_capacity(raw_users.len());
        let mut seen_tokens = HashSet::with_capacity(raw_users.len());
        for (idx, item) in raw_users.into_iter().enumerate() {
            let mut obj = JsonObject::from_value(item, format!("{users_path}[{idx}]"))?;
            let name_path = obj.field_path("name");
            let name = required_string(&mut obj, "name")?;
            if name.contains('\0') {
                return Err(invalid(
                    &name_path,
                    "hysteriaRealm user name cannot contain NUL bytes",
                ));
            }
            if !seen_names.insert(name.clone()) {
                return Err(invalid(&name_path, "duplicate hysteriaRealm user name"));
            }
            let tok_path = obj.field_path("token");
            let raw_tok = required_string(&mut obj, "token")?;
            validate_visible_header_secret(&raw_tok, &tok_path, "token")?;
            if !seen_tokens.insert(raw_tok.as_bytes().to_vec()) {
                return Err(invalid(&tok_path, "duplicate hysteriaRealm user token"));
            }
            let max_realms_path = obj.field_path("maxRealms");
            let max_realms = match obj.take_exact("maxRealms") {
                None => 0,
                Some(val) => u32::try_from(integer(&max_realms_path, &val)?)
                    .map_err(|_| invalid(&max_realms_path, "maxRealms must be in 0..=4294967295"))?,
            };
            let account_id = hysteria_realm_account_id(&raw_tok);
            let control = parse_account_control(&mut obj, policy_refs, startup_now_ms, warnings)?;
            obj.finish()?;
            users.push(NativeHysteriaRealmInboundUser {
                name: name.into_boxed_str(),
                token: Zeroizing::new(raw_tok.into_boxed_str()),
                account_id,
                max_realms,
                control,
            });
        }
    }

    let ttl_path = settings.field_path("sessionTtlSecs");
    let session_ttl_secs = match settings.take_exact("sessionTtlSecs") {
        None => DEFAULT_SESSION_TTL_SECS,
        Some(val) => {
            let secs = integer(&ttl_path, &val)?;
            if secs == 0 {
                return Err(invalid(&ttl_path, "sessionTtlSecs must be positive"));
            }
            secs
        }
    };

    let pending_path = settings.field_path("maxPendingAttemptsPerRealm");
    let max_pending_attempts_per_realm = match settings.take_exact("maxPendingAttemptsPerRealm") {
        None => DEFAULT_MAX_PENDING_ATTEMPTS_PER_REALM,
        Some(val) => {
            let n = integer(&pending_path, &val)?;
            usize::try_from(n)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(&pending_path, "maxPendingAttemptsPerRealm must be positive"))?
        }
    };

    let is_abstract_unix = object
        .get_exact("listen")
        .and_then(|v| v.get("unixPath"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|p| p.starts_with('@'));
    let (trusted_proxies, explicit_trusted_xff_unix_path) =
        match settings.take_exact("trustedXForwardedFor") {
            Some(value) => {
                let txf_path = settings.field_path("trustedXForwardedFor");
                let parsed =
                    access_control::trusted_proxies(value, &txf_path, rule_sets, warnings)?;
                if is_abstract_unix && parsed.as_ref().is_some_and(|proxies| proxies.trusts_unix()) {
                    return Err(invalid(
                        &txf_path,
                        "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                    ));
                }
                let exp = parsed
                    .as_ref()
                    .is_some_and(|proxies| proxies.trusts_unix())
                    .then(|| txf_path.into_boxed_str());
                (parsed, exp)
            }
            None => (
                default_proxies.and_then(|proxies| {
                    if is_abstract_unix && proxies.trusts_unix() {
                        proxies.strip_unix().map(Arc::new)
                    } else {
                        Some(Arc::clone(proxies))
                    }
                }),
                None,
            ),
        };

    settings.finish()?;

    let (tls, stream, handshake_timeout_secs) =
        parse_hysteria_realm_security(object, certificates, warnings)?;

    let plan = NativeHysteriaRealmInboundPlan {
        users: users.into_boxed_slice(),
        session_ttl_secs,
        max_pending_attempts_per_realm,
        trusted_proxies,
        explicit_trusted_xff_unix_path,
        tls,
        handshake_timeout_secs,
        unix_listen: None,
    };
    Ok((plan, stream, handshake_timeout_secs))
}
