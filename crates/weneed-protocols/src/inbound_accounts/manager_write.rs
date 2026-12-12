// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::{
    ApiInboundAuthModeRequest, ApiNullableUpdate, ApiUserCreateRequest, ApiUserDeleteRequest,
    ApiUserPatchRequest, NativeAccountControl,
};
use zeroize::Zeroizing;

use crate::{
    AnyTlsPatchError, Hysteria2PatchError, HysteriaRealmPatchError, ShadowsocksPatchError,
    TrojanPatchError, TuicPatchError, VlessPatchError, VmessPatchError,
};

use super::endpoints_diff::map_proxy_err;
use super::types::{
    AuthModeResult, InboundAccountError, InboundAccountManager, ManagedInbound, ManagedUserView,
    UserDeleteResult, UserMutationResult,
};

impl InboundAccountManager {
    /// Adds a live user to an inbound (`L14-01`). Caller must hold `RuntimeGenerationState` lock.
    ///
    /// # Errors
    /// Returns [`InboundAccountError`] on missing inbound or invalid user specification.
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches live user creation uniformly across all 9 managed inbound protocol variants"
    )]
    pub fn add_user(
        &self,
        tag: &str,
        req: &ApiUserCreateRequest,
    ) -> Result<UserMutationResult, InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                tag,
                protocol,
                store,
                ..
            } => {
                if req.uuid.is_some() || req.flow.is_some() || req.name.is_some() {
                    return Err(InboundAccountError::Validation(
                        "HTTP/SOCKS/Mixed inbound user accepts username and password, not uuid/flow/name"
                            .to_owned(),
                    ));
                }
                let Some(username) = req.username.clone() else {
                    return Err(InboundAccountError::Validation(
                        "missing required field 'username'".to_owned(),
                    ));
                };
                self.validate_policy_name(req.policy.as_deref())?;
                let password = req
                    .password
                    .clone()
                    .unwrap_or_else(|| Zeroizing::new(String::new()));
                let control = NativeAccountControl {
                    enabled: req.enabled,
                    not_before_unix_ms: req.not_before_unix_ms,
                    expires_at_unix_ms: req.expires_at_unix_ms,
                    policy: req.policy.as_deref().map(Into::into),
                };
                let view = store
                    .add_user(username, password, control)
                    .map_err(map_proxy_err)?;
                let pstr = protocol.as_str();
                self.publish_user_mutation("create", tag, pstr, Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: pstr,
                    user: ManagedUserView::Proxy {
                        protocol: pstr,
                        user: view,
                    },
                    kicked_sessions: 0,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Vless { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "vless", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "vless",
                    user: ManagedUserView::Vless { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::AnyTls { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "anytls", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "anytls",
                    user: ManagedUserView::AnyTls { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::Hysteria2 { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "hysteria2", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "hysteria2",
                    user: ManagedUserView::Hysteria2 { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::HysteriaRealm { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation(
                    "create",
                    tag,
                    "hysteriaRealm",
                    Some(&view.account_id),
                );
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "hysteriaRealm",
                    user: ManagedUserView::HysteriaRealm { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::Trojan { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "trojan", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "trojan",
                    user: ManagedUserView::Trojan { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::Vmess { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "vmess", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "vmess",
                    user: ManagedUserView::Vmess { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::Shadowsocks { tag, runtime } => {
                if !runtime.supports_live_user_api() {
                    return Err(InboundAccountError::Unsupported(
                        "Shadowsocks live user API requires multi-user mode",
                    ));
                }
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "shadowsocks", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "shadowsocks",
                    user: ManagedUserView::Shadowsocks { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
            ManagedInbound::Tuic { tag, runtime } => {
                let (view, warnings) = runtime
                    .add_user(req, &self.connection_policy)
                    .map_err(InboundAccountError::Validation)?;
                self.publish_user_mutation("create", tag, "tuic", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "tuic",
                    user: ManagedUserView::Tuic { user: view },
                    kicked_sessions: 0,
                    warnings,
                })
            }
        }
    }

    /// Patches an existing live user and immediately kicks active sessions if disabled, expired,
    /// password/flow changed, or policy profile changed (`L14-01`).
    ///
    /// # Errors
    /// Returns [`InboundAccountError`] on missing inbound/user or invalid fields.
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches live user patching and session revocation uniformly across all 9 managed inbound protocol variants"
    )]
    pub fn patch_user(
        &self,
        tag: &str,
        id: &str,
        req: &ApiUserPatchRequest,
    ) -> Result<UserMutationResult, InboundAccountError> {
        let now_ms = self.now_ms();
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                tag,
                protocol,
                store,
                ..
            } => {
                if req.flow.is_some() || req.name.is_some() {
                    return Err(InboundAccountError::Validation(
                        "HTTP/SOCKS/Mixed inbound user does not accept flow or name".to_owned(),
                    ));
                }
                let policy_upd = match &req.policy {
                    ApiNullableUpdate::Omitted => None,
                    ApiNullableUpdate::Clear => Some(None),
                    ApiNullableUpdate::Set(p) => {
                        self.validate_policy_name(Some(p.as_str()))?;
                        Some(Some(Box::from(p.as_str())))
                    }
                };
                let not_before = match req.not_before_unix_ms {
                    ApiNullableUpdate::Omitted => None,
                    ApiNullableUpdate::Clear => Some(None),
                    ApiNullableUpdate::Set(v) => Some(Some(v)),
                };
                let expires_at = match req.expires_at_unix_ms {
                    ApiNullableUpdate::Omitted => None,
                    ApiNullableUpdate::Clear => Some(None),
                    ApiNullableUpdate::Set(v) => Some(Some(v)),
                };
                let outcome = store
                    .patch_user(
                        id,
                        req.password.clone(),
                        req.enabled,
                        not_before,
                        expires_at,
                        policy_upd,
                        now_ms,
                    )
                    .map_err(map_proxy_err)?;
                let pstr = protocol.as_str();
                let kicked_sessions = if outcome.revoke_sessions {
                    self.kick_account_sessions(tag, &outcome.view.account_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, pstr, Some(&outcome.view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: pstr,
                    user: ManagedUserView::Proxy {
                        protocol: pstr,
                        user: outcome.view,
                    },
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Vless { tag, runtime } => {
                let (view, revoke_sessions, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        VlessPatchError::NotFound => InboundAccountError::UserNotFound,
                        VlessPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if revoke_sessions {
                    self.kick_account_sessions(tag, &view.account_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "vless", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "vless",
                    user: ManagedUserView::Vless { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::AnyTls { tag, runtime } => {
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        AnyTlsPatchError::NotFound => InboundAccountError::UserNotFound,
                        AnyTlsPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "anytls", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "anytls",
                    user: ManagedUserView::AnyTls { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Hysteria2 { tag, runtime } => {
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        Hysteria2PatchError::NotFound => InboundAccountError::UserNotFound,
                        Hysteria2PatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "hysteria2", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "hysteria2",
                    user: ManagedUserView::Hysteria2 { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::HysteriaRealm { tag, runtime } => {
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        HysteriaRealmPatchError::NotFound => InboundAccountError::UserNotFound,
                        HysteriaRealmPatchError::Validation(msg) => {
                            InboundAccountError::Validation(msg)
                        }
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation(
                    "update",
                    tag,
                    "hysteriaRealm",
                    Some(&view.account_id),
                );
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "hysteriaRealm",
                    user: ManagedUserView::HysteriaRealm { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Trojan { tag, runtime } => {
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        TrojanPatchError::NotFound => InboundAccountError::UserNotFound,
                        TrojanPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "trojan", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "trojan",
                    user: ManagedUserView::Trojan { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Vmess { tag, runtime } => {
                let (view, revoke_sessions, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        VmessPatchError::NotFound => InboundAccountError::UserNotFound,
                        VmessPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if revoke_sessions {
                    self.kick_account_sessions(tag, &view.account_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "vmess", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "vmess",
                    user: ManagedUserView::Vmess { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Shadowsocks { tag, runtime } => {
                if !runtime.supports_live_user_api() {
                    return Err(InboundAccountError::Unsupported(
                        "Shadowsocks live user API requires multi-user mode",
                    ));
                }
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        ShadowsocksPatchError::NotFound => InboundAccountError::UserNotFound,
                        ShadowsocksPatchError::Validation(msg) => {
                            InboundAccountError::Validation(msg)
                        }
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "shadowsocks", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "shadowsocks",
                    user: ManagedUserView::Shadowsocks { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Tuic { tag, runtime } => {
                let (view, revoke_account_id, warnings) = runtime
                    .patch_user(id, req, &self.connection_policy, now_ms)
                    .map_err(|e| match e {
                        TuicPatchError::NotFound => InboundAccountError::UserNotFound,
                        TuicPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = if let Some(kick_id) = revoke_account_id {
                    self.kick_account_sessions(tag, &kick_id)
                } else {
                    0
                };
                self.publish_user_mutation("update", tag, "tuic", Some(&view.account_id));
                Ok(UserMutationResult {
                    tag: tag.clone(),
                    protocol: "tuic",
                    user: ManagedUserView::Tuic { user: view },
                    kicked_sessions,
                    warnings,
                })
            }
        }
    }

    /// Deletes a live user while upholding `L14-02` and immediately kicks active sessions.
    ///
    /// # Errors
    /// Returns [`InboundAccountError`] on missing inbound/user or invalid deletion constraint.
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches live user deletion, open-proxy warnings, and session revocation across all 9 managed inbound protocol variants"
    )]
    pub fn delete_user(
        &self,
        tag: &str,
        id: &str,
        req: &ApiUserDeleteRequest,
    ) -> Result<UserDeleteResult, InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                tag,
                protocol,
                store,
                externally_reachable,
            } => {
                let outcome = store
                    .delete_user(id, req.allow_anonymous)
                    .map_err(map_proxy_err)?;
                let kicked_sessions = self.kick_account_sessions(tag, &outcome.account_id);
                let pstr = protocol.as_str();
                let mut warnings = Vec::new();
                if outcome.became_anonymous && *externally_reachable {
                    warnings.push(self.emit_open_proxy_warning(tag, pstr));
                }
                self.publish_user_mutation("delete", tag, pstr, Some(&outcome.account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: pstr,
                    account_id: outcome.account_id,
                    auth_required: store.auth_required(),
                    became_anonymous: outcome.became_anonymous,
                    remaining_users: outcome.remaining_users,
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Vless { tag, runtime } => {
                if !req.cascade && runtime.reverse_bound_user_id(id).is_some() {
                    return Err(InboundAccountError::Conflict(
                        "user is referenced by a vlessReverse portal; pass cascade=true to force delete"
                            .to_owned(),
                    ));
                }
                let account_id = runtime
                    .delete_user(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "vless", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "vless",
                    account_id,
                    auth_required: true,
                    became_anonymous: false,
                    remaining_users: runtime.total_user_count(),
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::AnyTls { tag, runtime } => {
                let account_id = runtime
                    .delete_user(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "anytls", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "anytls",
                    account_id,
                    auth_required: true,
                    became_anonymous: false,
                    remaining_users: runtime.total_user_count(),
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Hysteria2 { tag, runtime } => {
                let (account_id, remaining_users, became_anonymous, warnings) = runtime
                    .delete_user(id, req.allow_anonymous)
                    .map_err(|e| match e {
                        Hysteria2PatchError::NotFound => InboundAccountError::UserNotFound,
                        Hysteria2PatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "hysteria2", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "hysteria2",
                    account_id,
                    auth_required: true,
                    became_anonymous,
                    remaining_users,
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::HysteriaRealm { tag, runtime } => {
                let (account_id, remaining_users, became_anonymous, warnings) = runtime
                    .delete_user(id, req.allow_anonymous)
                    .map_err(|e| match e {
                        HysteriaRealmPatchError::NotFound => InboundAccountError::UserNotFound,
                        HysteriaRealmPatchError::Validation(msg) => {
                            InboundAccountError::Validation(msg)
                        }
                    })?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "hysteriaRealm", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "hysteriaRealm",
                    account_id,
                    auth_required: true,
                    became_anonymous,
                    remaining_users,
                    kicked_sessions,
                    warnings,
                })
            }
            ManagedInbound::Trojan { tag, runtime } => {
                let account_id = runtime
                    .delete_user(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "trojan", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "trojan",
                    account_id,
                    auth_required: true,
                    became_anonymous: false,
                    remaining_users: runtime.total_user_count(),
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Vmess { tag, runtime } => {
                let account_id = runtime
                    .delete_user(id)
                    .ok_or(InboundAccountError::UserNotFound)?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "vmess", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "vmess",
                    account_id,
                    auth_required: true,
                    became_anonymous: false,
                    remaining_users: runtime.total_user_count(),
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Shadowsocks { tag, runtime } => {
                if !runtime.supports_live_user_api() {
                    return Err(InboundAccountError::Unsupported(
                        "Shadowsocks live user delete requires multi-user mode",
                    ));
                }
                let account_id = runtime.remove_user(id).map_err(|e| match e {
                    ShadowsocksPatchError::NotFound => InboundAccountError::UserNotFound,
                    ShadowsocksPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                })?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "shadowsocks", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "shadowsocks",
                    account_id,
                    auth_required: true,
                    became_anonymous: false,
                    remaining_users: runtime.total_user_count(),
                    kicked_sessions,
                    warnings: Vec::new(),
                })
            }
            ManagedInbound::Tuic { tag, runtime } => {
                let (account_id, remaining_users, became_anonymous, warnings) = runtime
                    .delete_user(id, req.allow_anonymous)
                    .map_err(|e| match e {
                        TuicPatchError::NotFound => InboundAccountError::UserNotFound,
                        TuicPatchError::Validation(msg) => InboundAccountError::Validation(msg),
                    })?;
                let kicked_sessions = self.kick_account_sessions(tag, &account_id);
                self.publish_user_mutation("delete", tag, "tuic", Some(&account_id));
                Ok(UserDeleteResult {
                    tag: tag.clone(),
                    protocol: "tuic",
                    account_id,
                    auth_required: true,
                    became_anonymous,
                    remaining_users,
                    kicked_sessions,
                    warnings,
                })
            }
        }
    }

    /// Switches HTTP/SOCKS/Mixed authentication mode (`L14-02`).
    ///
    /// # Errors
    /// Returns `NotFound`, `Unsupported` on VLESS/AnyTLS/VMess, or `Validation` if missing `allowAnonymous: true` or non-empty accounts.
    pub fn set_auth_mode(
        &self,
        tag: &str,
        req: &ApiInboundAuthModeRequest,
    ) -> Result<AuthModeResult, InboundAccountError> {
        match self.get_inbound(tag)? {
            ManagedInbound::Proxy {
                tag,
                protocol,
                store,
                externally_reachable,
            } => {
                let was_required = store.auth_required();
                let auth_required = store
                    .set_auth_mode(req.auth_required, req.allow_anonymous)
                    .map_err(map_proxy_err)?;
                let pstr = protocol.as_str();
                let mut warnings = Vec::new();
                if was_required && !auth_required && *externally_reachable {
                    warnings.push(self.emit_open_proxy_warning(tag, pstr));
                }
                self.publish_user_mutation("authMode", tag, pstr, None);
                Ok(AuthModeResult {
                    tag: tag.clone(),
                    protocol: pstr,
                    auth_required,
                    warnings,
                })
            }
            ManagedInbound::Vless { .. } => Err(InboundAccountError::Unsupported(
                "VLESS inbound always requires authentication",
            )),
            ManagedInbound::AnyTls { .. } => Err(InboundAccountError::Unsupported(
                "AnyTLS inbound always requires authentication",
            )),
            ManagedInbound::Hysteria2 { .. } => Err(InboundAccountError::Unsupported(
                "Hysteria 2 inbound always requires authentication",
            )),
            ManagedInbound::HysteriaRealm { .. } => Err(InboundAccountError::Unsupported(
                "Hysteria Realm inbound always requires authentication",
            )),
            ManagedInbound::Trojan { .. } => Err(InboundAccountError::Unsupported(
                "Trojan inbound always requires authentication",
            )),
            ManagedInbound::Vmess { .. } => Err(InboundAccountError::Unsupported(
                "VMess inbound always requires authentication",
            )),
            ManagedInbound::Shadowsocks { .. } => Err(InboundAccountError::Unsupported(
                "Shadowsocks inbound auth mode cannot be changed via API",
            )),
            ManagedInbound::Tuic { .. } => Err(InboundAccountError::Unsupported(
                "TUIC inbound always requires authentication",
            )),
        }
    }

    /// Kicks all active connections/sessions belonging to one inbound user (`POST /users/{id}/kick`).
    ///
    /// # Errors
    /// Returns `InboundNotFound` or `UserNotFound` if absent.
    pub fn kick_user(&self, tag: &str, id: &str) -> Result<(&'static str, Box<str>, usize), InboundAccountError> {
        let user = self.get_user(tag, id)?;
        let protocol = match &user {
            ManagedUserView::Proxy { protocol, .. } => *protocol,
            ManagedUserView::Vless { .. } => "vless",
            ManagedUserView::AnyTls { .. } => "anytls",
            ManagedUserView::Hysteria2 { .. } => "hysteria2",
            ManagedUserView::HysteriaRealm { .. } => "hysteriaRealm",
            ManagedUserView::Trojan { .. } => "trojan",
            ManagedUserView::Vmess { .. } => "vmess",
            ManagedUserView::Shadowsocks { .. } => "shadowsocks",
            ManagedUserView::Tuic { .. } => "tuic",
        };
        let account_id: Box<str> = user.account_id().into();
        if let Ok(ManagedInbound::Vless { runtime, .. }) = self.get_inbound(tag) {
            runtime.kick_reverse_user(&account_id);
        }
        let kicked = self.kick_account_sessions(tag, &account_id);
        self.publish_user_mutation("kick", tag, protocol, Some(&account_id));
        Ok((protocol, account_id, kicked))
    }

}
