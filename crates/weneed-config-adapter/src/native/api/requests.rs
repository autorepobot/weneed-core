// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime HTTP management API & Clash request payload parsers.

use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use super::super::MAX_SAFE_INTEGER;
use super::super::strict_json;
use crate::json::JsonObject;

/// Typed payload decoded from `POST /api/v1/reload`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApiReloadRequest {
    pub expected_config_gen: Option<u64>,
    pub discard_runtime_mutations: bool,
    pub allow_interruption: bool,
    /// Accept the risk of this cutover failing without a recovery plan.
    pub allow_without_recovery: bool,
    pub inline_config_json: Option<String>,
}

/// Optional nullable update in a JSON `PATCH` payload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ApiNullableUpdate<T> {
    #[default]
    Omitted,
    Clear,
    Set(T),
}

/// Typed payload decoded from `POST /api/v1/inbounds/{tag}/users`.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ApiUserCreateRequest {
    pub expected_config_gen: Option<u64>,
    pub username: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub token: Option<Zeroizing<String>>,
    pub max_realms: Option<u32>,
    pub uuid: Option<Zeroizing<String>>,
    pub name: Option<String>,
    pub flow: Option<String>,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<String>,
    pub public_key: Option<String>,
    pub pre_shared_key: Option<Zeroizing<String>>,
    pub endpoint: Option<Value>,
    pub allowed_ips: Option<Vec<String>>,
    pub persistent_keepalive_secs: Option<Value>,
    pub reserved: Option<Value>,
}

impl fmt::Debug for ApiUserCreateRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiUserCreateRequest")
            .field("expected_config_gen", &self.expected_config_gen)
            .field("username", &self.username.as_deref().map(String::as_str))
            .field("has_password", &self.password.is_some())
            .field("has_token", &self.token.is_some())
            .field("max_realms", &self.max_realms)
            .field("has_uuid", &self.uuid.is_some())
            .field("has_public_key", &self.public_key.is_some())
            .field("has_pre_shared_key", &self.pre_shared_key.is_some())
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// Typed payload decoded from `PATCH`/`PUT /api/v1/inbounds/{tag}/users/{id}`.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ApiUserPatchRequest {
    pub expected_config_gen: Option<u64>,
    pub password: Option<Zeroizing<String>>,
    pub token: Option<Zeroizing<String>>,
    pub max_realms: Option<u32>,
    pub name: Option<String>,
    pub flow: Option<String>,
    pub enabled: Option<bool>,
    pub not_before_unix_ms: ApiNullableUpdate<i64>,
    pub expires_at_unix_ms: ApiNullableUpdate<i64>,
    pub policy: ApiNullableUpdate<String>,
    pub public_key: Option<String>,
    pub pre_shared_key: ApiNullableUpdate<Zeroizing<String>>,
    pub endpoint: ApiNullableUpdate<Value>,
    pub allowed_ips: Option<Vec<String>>,
    pub persistent_keepalive_secs: Option<Value>,
    pub reserved: Option<Value>,
}

impl fmt::Debug for ApiUserPatchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApiUserPatchRequest")
            .field("expected_config_gen", &self.expected_config_gen)
            .field("has_password", &self.password.is_some())
            .field("has_token", &self.token.is_some())
            .field("max_realms", &self.max_realms)
            .field("has_pre_shared_key", &matches!(self.pre_shared_key, ApiNullableUpdate::Set(_)))
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// Typed payload decoded from `DELETE /api/v1/inbounds/{tag}/users/{id}`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApiUserDeleteRequest {
    pub expected_config_gen: Option<u64>,
    pub allow_anonymous: bool,
    pub cascade: bool,
}

/// Typed payload decoded from `PUT /api/v1/inbounds/{tag}/auth-mode`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApiInboundAuthModeRequest {
    pub expected_config_gen: Option<u64>,
    pub auth_required: bool,
    pub allow_anonymous: bool,
}

/// Typed payload decoded from `POST /api/v1/inbounds/{tag}/users/{id}/kick`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApiUserKickRequest {
    pub expected_config_gen: Option<u64>,
}

/// Parses `PUT /api/v1/mode` JSON request body (`{"mode":"..."}`).
///
/// # Errors
/// Returns a concise client error message if the JSON is malformed or missing `mode`.
pub fn parse_api_mode_request(body: &[u8]) -> Result<String, String> {
    let obj = parse_api_object(body)?;
    extract_nonempty_string(obj, "mode")
}

/// Parses `PUT /api/v1/groups/{tag}` JSON request body (`{"selected":"..."}`).
///
/// # Errors
/// Returns a concise client error message if the JSON is malformed or missing `selected`.
pub fn parse_api_group_select_request(body: &[u8]) -> Result<String, String> {
    let obj = parse_api_object(body)?;
    extract_nonempty_string(obj, "selected")
}

/// Parses Clash-compatible `PUT /proxies/{name}` JSON request body (`{"name":"..."}`).
///
/// # Errors
/// Returns a concise client error message if the JSON is malformed or missing `name`.
pub fn parse_clash_proxy_select_request(body: &[u8]) -> Result<String, String> {
    let obj = parse_api_object(body)?;
    extract_nonempty_string(obj, "name")
}

/// Parses Clash-compatible `PATCH /configs` JSON request body (`{"mode":"..."}`).
///
/// # Errors
/// Returns a concise client error message if the JSON is invalid.
pub fn parse_clash_configs_patch_request(body: &[u8]) -> Result<Option<String>, String> {
    let mut obj = parse_api_object(body)?;
    match obj.take_exact("mode") {
        None => {
            obj.finish().map_err(|e| e.to_string())?;
            Ok(None)
        }
        Some(Value::String(s)) if !s.is_empty() => {
            obj.finish().map_err(|e| e.to_string())?;
            Ok(Some(s))
        }
        _ => Err("mode must be a non-empty string".to_owned()),
    }
}

/// Parses `POST /api/v1/reload` request body (empty body or JSON object).
///
/// # Errors
/// Returns a concise client error message if the JSON is malformed or uses invalid field types.
pub fn parse_api_reload_request(body: &[u8]) -> Result<ApiReloadRequest, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(ApiReloadRequest::default());
    }
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = match obj.take_exact("expectedConfigGen") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n
            .as_u64()
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .map(Some)
            .ok_or_else(|| "expectedConfigGen must be a non-negative integer".to_owned())?,
        Some(_) => return Err("expectedConfigGen must be a non-negative integer".to_owned()),
    };
    let discard_runtime_mutations = match obj.take_exact("discardRuntimeMutations") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => return Err("discardRuntimeMutations must be a boolean".to_owned()),
    };
    let allow_interruption = match obj.take_exact("allowInterruption") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => return Err("allowInterruption must be a boolean".to_owned()),
    };
    let allow_without_recovery = match obj.take_exact("allowWithoutRecovery") {
        None => false,
        Some(Value::Bool(b)) => b,
        Some(_) => return Err("allowWithoutRecovery must be a boolean".to_owned()),
    };
    let inline_config_json = match obj.take_exact("config") {
        None | Some(Value::Null) => None,
        Some(val @ Value::Object(_)) => {
            let serialized = serde_json::to_string(&val).map_err(|e| e.to_string())?;
            Some(serialized)
        }
        Some(Value::String(raw)) => Some(raw),
        Some(_) => return Err("config must be a JSON object or string".to_owned()),
    };
    obj.finish().map_err(|e| e.to_string())?;
    Ok(ApiReloadRequest {
        expected_config_gen,
        discard_runtime_mutations,
        allow_interruption,
        allow_without_recovery,
        inline_config_json,
    })
}

/// Parses `POST /api/v1/ws-ticket` request body (empty or `{}`).
///
/// # Errors
/// Returns a concise client error message if the body is neither empty nor `{}`.
pub fn parse_api_ws_ticket_request(body: &[u8]) -> Result<(), String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let obj = parse_api_object(body)?;
    obj.finish().map_err(|e| e.to_string())
}

/// Parses `POST /api/v1/inbounds/{tag}/users` request body.
///
/// # Errors
/// Returns a client error string on malformed JSON, duplicate keys, or invalid field types.
#[allow(
    clippy::too_many_lines,
    reason = "management API user creation payload parser validates all protocol-specific optional credential and peer fields"
)]
pub fn parse_api_user_create_request(body: &[u8]) -> Result<ApiUserCreateRequest, String> {
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = take_api_expected_gen(&mut obj)?;
    let username = take_api_opt_zeroizing_string(&mut obj, "username")?;
    let password = take_api_opt_zeroizing_string(&mut obj, "password")?;
    let token = take_api_opt_zeroizing_string(&mut obj, "token")?;
    let max_realms = match obj.take_exact("maxRealms") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(
            n.as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "field 'maxRealms' must be an unsigned 32-bit integer".to_owned())?,
        ),
        Some(_) => return Err("field 'maxRealms' must be an unsigned 32-bit integer".to_owned()),
    };
    let uuid = take_api_opt_zeroizing_string(&mut obj, "uuid")?;
    let name = match obj.take_exact("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'name' must be a string".to_owned()),
    };
    let flow = match obj.take_exact("flow") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'flow' must be a string".to_owned()),
    };
    let enabled = match obj.take_exact("enabled") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => b,
        Some(_) => return Err("field 'enabled' must be a boolean".to_owned()),
    };
    let not_before_unix_ms = match obj.take_exact("notBefore") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => {
            Some(super::super::connection_policy::parse_rfc3339_unix_ms(&s).map_err(str::to_owned)?)
        }
        Some(_) => return Err("notBefore must be an RFC 3339 string with timezone".to_owned()),
    };
    let expires_at_unix_ms = match obj.take_exact("expiresAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => {
            Some(super::super::connection_policy::parse_rfc3339_unix_ms(&s).map_err(str::to_owned)?)
        }
        Some(_) => return Err("expiresAt must be an RFC 3339 string with timezone".to_owned()),
    };
    let policy = match obj.take_exact("policy") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'policy' must be a string".to_owned()),
    };
    let public_key = match obj.take_exact("publicKey") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'publicKey' must be a string".to_owned()),
    };
    let pre_shared_key = take_api_opt_zeroizing_string(&mut obj, "preSharedKey")?;
    let endpoint = match obj.take_exact("endpoint") {
        None | Some(Value::Null) => None,
        Some(val @ Value::Object(_)) => Some(val),
        Some(_) => return Err("field 'endpoint' must be an object".to_owned()),
    };
    let allowed_ips = match obj.take_exact("allowedIps") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Value::String(s) = item else {
                    return Err("field 'allowedIps' must be an array of CIDR strings".to_owned());
                };
                out.push(s);
            }
            Some(out)
        }
        Some(_) => return Err("field 'allowedIps' must be an array of CIDR strings".to_owned()),
    };
    let persistent_keepalive_secs = match obj.take_exact("persistentKeepaliveSecs") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    };
    let reserved = match obj.take_exact("reserved") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    };
    obj.finish().map_err(|e| e.to_string())?;
    if let (Some(nb), Some(exp)) = (not_before_unix_ms, expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    Ok(ApiUserCreateRequest {
        expected_config_gen,
        username,
        password,
        token,
        max_realms,
        uuid,
        name,
        flow,
        enabled,
        not_before_unix_ms,
        expires_at_unix_ms,
        policy,
        public_key,
        pre_shared_key,
        endpoint,
        allowed_ips,
        persistent_keepalive_secs,
        reserved,
    })
}

/// Parses `PATCH`/`PUT /api/v1/inbounds/{tag}/users/{id}` request body.
///
/// # Errors
/// Returns a client error string on malformed JSON, duplicate keys, or invalid field types.
#[allow(
    clippy::too_many_lines,
    reason = "management API user patch payload parser validates tri-state nullable updates across all account fields"
)]
pub fn parse_api_user_patch_request(body: &[u8]) -> Result<ApiUserPatchRequest, String> {
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = take_api_expected_gen(&mut obj)?;
    let password = take_api_opt_zeroizing_string(&mut obj, "password")?;
    let token = take_api_opt_zeroizing_string(&mut obj, "token")?;
    let max_realms = match obj.take_exact("maxRealms") {
        None => None,
        Some(Value::Number(n)) => Some(
            n.as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "field 'maxRealms' must be an unsigned 32-bit integer".to_owned())?,
        ),
        Some(_) => return Err("field 'maxRealms' must be an unsigned 32-bit integer".to_owned()),
    };
    let name = match obj.take_exact("name") {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'name' must be a string".to_owned()),
    };
    let flow = match obj.take_exact("flow") {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'flow' must be a string".to_owned()),
    };
    let enabled = match obj.take_exact("enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(b),
        Some(_) => return Err("field 'enabled' must be a boolean".to_owned()),
    };
    let not_before_unix_ms = match obj.take_exact("notBefore") {
        None => ApiNullableUpdate::Omitted,
        Some(Value::Null) => ApiNullableUpdate::Clear,
        Some(Value::String(s)) if s.is_empty() => ApiNullableUpdate::Clear,
        Some(Value::String(s)) => ApiNullableUpdate::Set(
            super::super::connection_policy::parse_rfc3339_unix_ms(&s).map_err(str::to_owned)?,
        ),
        Some(_) => return Err("notBefore must be an RFC 3339 string or null".to_owned()),
    };
    let expires_at_unix_ms = match obj.take_exact("expiresAt") {
        None => ApiNullableUpdate::Omitted,
        Some(Value::Null) => ApiNullableUpdate::Clear,
        Some(Value::String(s)) if s.is_empty() => ApiNullableUpdate::Clear,
        Some(Value::String(s)) => ApiNullableUpdate::Set(
            super::super::connection_policy::parse_rfc3339_unix_ms(&s).map_err(str::to_owned)?,
        ),
        Some(_) => return Err("expiresAt must be an RFC 3339 string or null".to_owned()),
    };
    let policy = match obj.take_exact("policy") {
        None => ApiNullableUpdate::Omitted,
        Some(Value::Null) => ApiNullableUpdate::Clear,
        Some(Value::String(s)) => {
            if s.is_empty() {
                return Err("field 'policy' must be a non-empty string or null".to_owned());
            }
            ApiNullableUpdate::Set(s)
        }
        Some(_) => return Err("field 'policy' must be a string or null".to_owned()),
    };
    let public_key = match obj.take_exact("publicKey") {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("field 'publicKey' must be a string".to_owned()),
    };
    let pre_shared_key = match obj.take_exact("preSharedKey") {
        None => ApiNullableUpdate::Omitted,
        Some(Value::Null) => ApiNullableUpdate::Clear,
        Some(Value::String(s)) if s.is_empty() => ApiNullableUpdate::Clear,
        Some(Value::String(s)) => ApiNullableUpdate::Set(Zeroizing::new(s)),
        Some(_) => return Err("field 'preSharedKey' must be a string or null".to_owned()),
    };
    let endpoint = match obj.take_exact("endpoint") {
        None => ApiNullableUpdate::Omitted,
        Some(Value::Null) => ApiNullableUpdate::Clear,
        Some(val @ Value::Object(_)) => ApiNullableUpdate::Set(val),
        Some(_) => return Err("field 'endpoint' must be an object or null".to_owned()),
    };
    let allowed_ips = match obj.take_exact("allowedIps") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Value::String(s) = item else {
                    return Err("field 'allowedIps' must be an array of CIDR strings".to_owned());
                };
                out.push(s);
            }
            Some(out)
        }
        Some(_) => return Err("field 'allowedIps' must be an array of CIDR strings".to_owned()),
    };
    let persistent_keepalive_secs = match obj.take_exact("persistentKeepaliveSecs") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    };
    let reserved = match obj.take_exact("reserved") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    };
    obj.finish().map_err(|e| e.to_string())?;
    Ok(ApiUserPatchRequest {
        expected_config_gen,
        password,
        token,
        max_realms,
        name,
        flow,
        enabled,
        not_before_unix_ms,
        expires_at_unix_ms,
        policy,
        public_key,
        pre_shared_key,
        endpoint,
        allowed_ips,
        persistent_keepalive_secs,
        reserved,
    })
}

/// Parses `DELETE /api/v1/inbounds/{tag}/users/{id}` request body (empty or JSON object).
///
/// # Errors
/// Returns a client error string on malformed JSON or invalid fields.
pub fn parse_api_user_delete_request(body: &[u8]) -> Result<ApiUserDeleteRequest, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(ApiUserDeleteRequest::default());
    }
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = take_api_expected_gen(&mut obj)?;
    let allow_anonymous = take_api_opt_bool(&mut obj, "allowAnonymous")?.unwrap_or(false);
    let cascade = take_api_opt_bool(&mut obj, "cascade")?.unwrap_or(false);
    obj.finish().map_err(|e| e.to_string())?;
    Ok(ApiUserDeleteRequest {
        expected_config_gen,
        allow_anonymous,
        cascade,
    })
}

/// Parses `PUT /api/v1/inbounds/{tag}/auth-mode` request body.
///
/// # Errors
/// Returns a client error string on malformed JSON or missing `authRequired`.
pub fn parse_api_inbound_auth_mode_request(
    body: &[u8],
) -> Result<ApiInboundAuthModeRequest, String> {
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = take_api_expected_gen(&mut obj)?;
    let auth_required = take_api_opt_bool(&mut obj, "authRequired")?
        .ok_or_else(|| "missing required field 'authRequired'".to_owned())?;
    let allow_anonymous = take_api_opt_bool(&mut obj, "allowAnonymous")?.unwrap_or(false);
    obj.finish().map_err(|e| e.to_string())?;
    Ok(ApiInboundAuthModeRequest {
        expected_config_gen,
        auth_required,
        allow_anonymous,
    })
}

/// Parses `POST /api/v1/inbounds/{tag}/users/{id}/kick` request body (empty or JSON object).
///
/// # Errors
/// Returns a client error string on malformed JSON or unknown fields.
pub fn parse_api_user_kick_request(body: &[u8]) -> Result<ApiUserKickRequest, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(ApiUserKickRequest::default());
    }
    let mut obj = parse_api_object(body)?;
    let expected_config_gen = take_api_expected_gen(&mut obj)?;
    obj.finish().map_err(|e| e.to_string())?;
    Ok(ApiUserKickRequest {
        expected_config_gen,
    })
}

fn take_api_expected_gen(obj: &mut JsonObject) -> Result<Option<u64>, String> {
    match obj.take_exact("expectedConfigGen") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .map(Some)
            .ok_or_else(|| "expectedConfigGen must be a non-negative integer".to_owned()),
        Some(_) => Err("expectedConfigGen must be a non-negative integer".to_owned()),
    }
}

fn take_api_opt_bool(obj: &mut JsonObject, field: &str) -> Result<Option<bool>, String> {
    match obj.take_exact(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(_) => Err(format!("field '{field}' must be a boolean")),
    }
}

fn take_api_opt_zeroizing_string(
    obj: &mut JsonObject,
    field: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    match obj.take_exact(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(Zeroizing::new(s))),
        Some(_) => Err(format!("field '{field}' must be a string")),
    }
}

fn parse_api_object(body: &[u8]) -> Result<JsonObject, String> {
    let text = std::str::from_utf8(body).map_err(|_| "request body must be valid UTF-8".to_owned())?;
    let (obj, duplicate) = strict_json::parse(text).map_err(|e| e.to_string())?;
    if let Some(dup) = duplicate {
        return Err(format!("duplicate JSON field at {dup}"));
    }
    Ok(obj)
}

fn extract_nonempty_string(
    mut obj: JsonObject,
    field: &str,
) -> Result<String, String> {
    let val = obj
        .take_exact(field)
        .ok_or_else(|| format!("missing required field '{field}'"))?;
    let Value::String(text) = val else {
        return Err(format!("field '{field}' must be a string"));
    };
    if text.is_empty() {
        return Err(format!("field '{field}' must be non-empty"));
    }
    obj.finish().map_err(|e| e.to_string())?;
    Ok(text)
}

