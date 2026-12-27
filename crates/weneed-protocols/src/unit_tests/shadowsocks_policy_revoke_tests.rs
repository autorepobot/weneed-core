// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    LiveUserEntry, MutableState, ShadowsocksInboundRuntime, ShadowsocksInboundRuntimeInner,
};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use weneed_config_adapter::{
    ApiNullableUpdate, ApiUserPatchRequest, NativeAccountControl, NativeConnectionPolicyPlan,
    ShadowsocksMethod,
};
use weneed_reality_server_flight::CancellationToken;
use zeroize::Zeroizing;

fn make_user_entry(id: &str, key_byte: u8, policy: Option<&str>) -> LiveUserEntry {
    LiveUserEntry {
        master_key: Zeroizing::new(vec![key_byte; 16]),
        raw_password: Some(Zeroizing::new(Box::from("initial-password"))),
        eih_id: Some([key_byte; 16]),
        account_id: Box::from(id),
        name: Box::from("member"),
        control: NativeAccountControl {
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: policy.map(Box::<str>::from),
        },
        cancel: CancellationToken::new(),
    }
}

fn make_runtime(users: Vec<LiveUserEntry>) -> ShadowsocksInboundRuntime {
    let mut state = MutableState {
        is_multi_user: true,
        is_relay: false,
        server_psk: None,
        users,
        eih_index: HashMap::new(),
        relays: Vec::new(),
        relay_eih_index: HashMap::new(),
    };
    state.rebuild_indexes();
    ShadowsocksInboundRuntime {
        inner: Arc::new(ShadowsocksInboundRuntimeInner {
            method: ShadowsocksMethod::Ss2022Aes128Gcm,
            udp_relay: false,
            clock: None,
            ss2022_salt_cache: None,
            ss2022_udp_windows: None,
            legacy_bloom: None,
            legacy_udp_guard: None,
            state: RwLock::new(state),
        }),
    }
}

fn current_cancel_token(runtime: &ShadowsocksInboundRuntime) -> CancellationToken {
    let guard = runtime
        .inner
        .state
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.users[0].cancel.clone()
}

#[test]
fn policy_clear_on_active_user_revokes_sessions() {
    let runtime = make_runtime(vec![make_user_entry("ss-live-1", 1_u8, Some("p1"))]);
    let policy_plan = NativeConnectionPolicyPlan::default();
    let cancel_before = current_cancel_token(&runtime);
    let req = ApiUserPatchRequest {
        policy: ApiNullableUpdate::Clear,
        ..ApiUserPatchRequest::default()
    };
    let result = runtime.patch_user("ss-live-1", &req, &policy_plan, 10_000);
    assert!(result.is_ok(), "policy-clear-must-revoke-active-sessions");
    let Ok((view, revoke_id, _warnings)) = result else {
        return;
    };
    assert!(
        view.control.policy.is_none(),
        "policy-clear-must-revoke-active-sessions"
    );
    assert!(
        revoke_id.as_deref() == Some("ss-live-1") && cancel_before.is_cancelled(),
        "policy-clear-must-revoke-active-sessions"
    );
}

#[test]
fn non_policy_patch_revocation_controls_preserved() {
    let policy_plan = NativeConnectionPolicyPlan::default();
    {
        let runtime = make_runtime(vec![make_user_entry("ss-live-1", 1_u8, Some("p1"))]);
        let cancel_before = current_cancel_token(&runtime);
        let req = ApiUserPatchRequest {
            name: Some(String::from("renamed")),
            ..ApiUserPatchRequest::default()
        };
        let result = runtime.patch_user("ss-live-1", &req, &policy_plan, 10_000);
        assert!(result.is_ok(), "name-only patch must succeed");
        let Ok((view, revoke_id, _warnings)) = result else {
            return;
        };
        assert!(
            view.name.as_ref() == "renamed"
                && view.control.policy.as_deref() == Some("p1")
                && revoke_id.is_none()
                && !cancel_before.is_cancelled(),
            "name-only patch with unchanged policy must not revoke sessions"
        );
    }
    {
        let runtime = make_runtime(vec![make_user_entry("ss-live-1", 1_u8, None)]);
        let cancel_before = current_cancel_token(&runtime);
        let req = ApiUserPatchRequest {
            policy: ApiNullableUpdate::Clear,
            ..ApiUserPatchRequest::default()
        };
        let result = runtime.patch_user("ss-live-1", &req, &policy_plan, 10_000);
        assert!(result.is_ok(), "idempotent policy clear must succeed");
        let Ok((_view, revoke_id, _warnings)) = result else {
            return;
        };
        assert!(
            revoke_id.is_none() && !cancel_before.is_cancelled(),
            "clearing an already absent policy must not revoke sessions"
        );
    }
    {
        let runtime = make_runtime(vec![make_user_entry("ss-live-1", 1_u8, Some("p1"))]);
        let cancel_before = current_cancel_token(&runtime);
        let req = ApiUserPatchRequest {
            enabled: Some(false),
            ..ApiUserPatchRequest::default()
        };
        let result = runtime.patch_user("ss-live-1", &req, &policy_plan, 10_000);
        assert!(result.is_ok(), "disable patch must succeed");
        let Ok((view, revoke_id, _warnings)) = result else {
            return;
        };
        assert!(
            !view.control.enabled && revoke_id.is_some() && cancel_before.is_cancelled(),
            "disabling an active user must revoke active sessions"
        );
    }
    {
        let runtime = make_runtime(vec![make_user_entry("ss-live-1", 1_u8, None)]);
        let cancel_before = current_cancel_token(&runtime);
        let req = ApiUserPatchRequest {
            password: Some(Zeroizing::new(String::from("AgICAgICAgICAgICAgICAg=="))),
            ..ApiUserPatchRequest::default()
        };
        let result = runtime.patch_user("ss-live-1", &req, &policy_plan, 10_000);
        assert!(result.is_ok(), "password change patch must succeed");
        let Ok((_view, revoke_id, _warnings)) = result else {
            return;
        };
        assert!(
            revoke_id.is_some() && cancel_before.is_cancelled(),
            "password change must revoke active sessions"
        );
    }
}
