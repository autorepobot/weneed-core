// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Both transports parse the same management values before comparison.
//! Omitted nullable fields, explicit removal and explicit values are distinct.
use super::{Action, MatchTag, Problem, Subject};
use crate::api_runtime::handlers::inbounds::merge_expected_gen;
use crate::api_runtime::operations::{Registry, RequestDigest};
use std::hash::Hash;
use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserCreateRequest, ApiUserDeleteRequest, ApiUserKickRequest,
    ApiUserPatchRequest, parse_api_user_create_request, parse_api_user_delete_request,
    parse_api_user_kick_request, parse_api_user_patch_request,
};

pub(in crate::api_runtime) enum Change {
    Create(Box<ApiUserCreateRequest>),
    Patch(Box<ApiUserPatchRequest>),
    Delete(ApiUserDeleteRequest),
    Kick(ApiUserKickRequest),
}

impl Change {
    pub(super) const fn action(&self) -> Action {
        match self {
            Self::Create(_) => Action::Create,
            Self::Patch(_) => Action::Patch,
            Self::Delete(_) => Action::Delete,
            Self::Kick(_) => Action::Kick,
        }
    }

    pub(super) fn parse(action: Action, body: &[u8]) -> Result<Self, Problem> {
        match action {
            Action::Create => parse_api_user_create_request(body)
                .map(Box::new)
                .map(Self::Create),
            Action::Patch => parse_api_user_patch_request(body)
                .map(Box::new)
                .map(Self::Patch),
            Action::Delete => parse_api_user_delete_request(body).map(Self::Delete),
            Action::Kick => parse_api_user_kick_request(body).map(Self::Kick),
        }
        .map_err(|_| Problem::Invalid("invalid peer request"))
    }

    pub(super) fn version(&self, condition: Option<u64>) -> Result<Option<u64>, Problem> {
        let body = match self {
            Self::Create(value) => value.expected_config_gen,
            Self::Patch(value) => value.expected_config_gen,
            Self::Delete(value) => value.expected_config_gen,
            Self::Kick(value) => value.expected_config_gen,
        };
        merge_expected_gen(condition, body).map_err(Problem::Invalid)
    }

    pub(super) fn fingerprint(
        &self,
        registry: &Registry,
        subject: &Subject,
        version: Option<u64>,
    ) -> Result<MatchTag, Problem> {
        let mut digest = registry.request_digest()?;
        digest.field(subject);
        digest.field(&version);
        match self {
            Self::Create(request) => create(&mut digest, request),
            Self::Patch(request) => patch(&mut digest, request),
            Self::Delete(ApiUserDeleteRequest {
                expected_config_gen: _,
                allow_anonymous,
                cascade,
            }) => {
                digest.field(&(allow_anonymous, cascade));
            }
            Self::Kick(ApiUserKickRequest {
                expected_config_gen: _,
            }) => {}
        }
        Ok(digest.finish_tag())
    }
}

fn nullable<T, H: Hash + ?Sized>(
    digest: &mut RequestDigest,
    update: &ApiNullableUpdate<T>,
    value: impl FnOnce(&T) -> &H,
) {
    match update {
        ApiNullableUpdate::Omitted => digest.field(&0_u8),
        ApiNullableUpdate::Clear => digest.field(&1_u8),
        ApiNullableUpdate::Set(item) => {
            digest.field(&2_u8);
            digest.field(value(item));
        }
    }
}

// Use exhaustive patterns: adding a new request field requires an explicit
// equality decision. The merged condition was already included above.
fn create(digest: &mut RequestDigest, request: &ApiUserCreateRequest) {
    let ApiUserCreateRequest {
        expected_config_gen: _,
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
        allowed_ips: _,
        persistent_keepalive_secs: _,
        reserved: _,
    } = request;
    digest.field(&(
        username.as_deref(),
        password.as_deref(),
        token.as_deref(),
        max_realms,
        uuid.as_deref(),
    ));
    digest.field(&(
        name,
        flow,
        enabled,
        not_before_unix_ms,
        expires_at_unix_ms,
        policy,
    ));
    digest.field(&(
        public_key,
        pre_shared_key.as_deref(),
        endpoint,
        request.wireguard_match_options(),
    ));
}

fn patch(digest: &mut RequestDigest, request: &ApiUserPatchRequest) {
    let ApiUserPatchRequest {
        expected_config_gen: _,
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
        allowed_ips: _,
        persistent_keepalive_secs: _,
        reserved: _,
    } = request;
    digest.field(&(
        password.as_deref(),
        token.as_deref(),
        max_realms,
        name,
        flow,
        enabled,
        public_key,
    ));
    nullable(digest, not_before_unix_ms, |v| v);
    nullable(digest, expires_at_unix_ms, |v| v);
    nullable(digest, policy, |v| v);
    nullable(digest, pre_shared_key, |v| v.as_str());
    nullable(digest, endpoint, |v| v);
    digest.field(&request.wireguard_match_options());
}
