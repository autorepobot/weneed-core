// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn realm_peer_name_does_not_shadow_canonical_account_id_lookup() {
    let rt = HysteriaRealmInboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let (decoy, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("decoy-realm-name".to_owned()),
                token: Some("decoy-realm-token-11".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add decoy realm user");
    let (victim, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("victim-realm-name".to_owned()),
                token: Some("victim-realm-token-22".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add victim realm user");
    assert_ne!(decoy.account_id, victim.account_id);
    rt.patch_user(
        decoy.account_id.as_ref(),
        &ApiUserPatchRequest {
            name: Some(victim.account_id.as_ref().to_owned()),
            ..Default::default()
        },
        &policy,
        1_000,
    )
    .expect("rename decoy name to victim realm account_id string");

    let found = rt
        .get_user(victim.account_id.as_ref())
        .expect("victim realm user exists by canonical account_id");
    assert_eq!(
        found.account_id, victim.account_id,
        "hysteriaRealm canonical account_id lookup returned wrong user"
    );

    let (removed_id, remaining, became_anonymous, _) = rt
        .delete_user(victim.account_id.as_ref(), false)
        .expect("delete victim realm user by canonical account_id");
    assert_eq!(removed_id, victim.account_id);
    assert_eq!(remaining, 1);
    assert!(!became_anonymous);
    assert_eq!(rt.total_user_count(), 1);
    assert!(rt.get_user("victim-realm-name").is_none());
    let surviving = rt
        .get_user(decoy.account_id.as_ref())
        .expect("decoy realm user survives deletion targeting victim");
    assert_eq!(surviving.account_id, decoy.account_id);
}

#[test]
fn realm_canonical_account_id_crud_without_name_collision_control() {
    let rt = HysteriaRealmInboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let (alpha, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("alpha-realm-name".to_owned()),
                token: Some("alpha-realm-token-33".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add alpha realm user");
    let (beta, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("beta-realm-name".to_owned()),
                token: Some("beta-realm-token-44".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add beta realm user");
    let got_beta = rt
        .get_user(beta.account_id.as_ref())
        .expect("beta realm user present by account_id");
    assert_eq!(got_beta.account_id, beta.account_id);
    let (patched_alpha, _, _) = rt
        .patch_user(
            alpha.account_id.as_ref(),
            &ApiUserPatchRequest {
                enabled: Some(false),
                ..Default::default()
            },
            &policy,
            1_000,
        )
        .expect("disable alpha realm user by account_id");
    assert_eq!(patched_alpha.account_id, alpha.account_id);
    assert!(!patched_alpha.control.enabled);
    let (removed_beta, remaining, became_anonymous, _) = rt
        .delete_user(beta.account_id.as_ref(), false)
        .expect("delete beta realm user by account_id");
    assert_eq!(removed_beta, beta.account_id);
    assert_eq!(remaining, 1);
    assert!(!became_anonymous);
    assert!(rt.get_user(beta.account_id.as_ref()).is_none());
    assert!(rt.get_user(alpha.account_id.as_ref()).is_some());
}
