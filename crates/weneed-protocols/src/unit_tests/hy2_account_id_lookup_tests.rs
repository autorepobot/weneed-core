// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn hy2_peer_name_does_not_shadow_canonical_account_id_lookup() {
    let rt = Hysteria2InboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let (decoy, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("decoy-display".to_owned()),
                password: Some("decoy-hy2-password-1".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add decoy user");
    let (victim, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("victim-display".to_owned()),
                password: Some("victim-hy2-password-2".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add victim user");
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
    .expect("rename decoy display name to victim account_id string");

    let found = rt
        .get_user(victim.account_id.as_ref())
        .expect("victim exists by canonical account_id");
    assert_eq!(
        found.account_id, victim.account_id,
        "canonical account_id lookup returned wrong user"
    );

    let (removed_id, remaining, became_anonymous, _) = rt
        .delete_user(victim.account_id.as_ref(), false)
        .expect("delete victim by canonical account_id");
    assert_eq!(removed_id, victim.account_id);
    assert_eq!(remaining, 1);
    assert!(!became_anonymous);
    assert_eq!(rt.total_user_count(), 1);
    assert!(rt.get_user("victim-display").is_none());
    let surviving = rt
        .get_user(decoy.account_id.as_ref())
        .expect("decoy survives deletion targeting victim account_id");
    assert_eq!(surviving.account_id, decoy.account_id);
}

#[test]
fn hy2_canonical_account_id_crud_without_name_collision_control() {
    let rt = Hysteria2InboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let (alpha, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("alpha-display".to_owned()),
                password: Some("alpha-hy2-password-9".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add alpha user");
    let (beta, _) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("beta-display".to_owned()),
                password: Some("beta-hy2-password-8".to_owned().into()),
                enabled: true,
                ..Default::default()
            },
            &policy,
        )
        .expect("add beta user");
    let got_beta = rt
        .get_user(beta.account_id.as_ref())
        .expect("beta present by account_id");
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
        .expect("disable alpha by account_id");
    assert_eq!(patched_alpha.account_id, alpha.account_id);
    assert!(!patched_alpha.control.enabled);
    let (removed_beta, remaining, became_anonymous, _) = rt
        .delete_user(beta.account_id.as_ref(), false)
        .expect("delete beta by account_id");
    assert_eq!(removed_beta, beta.account_id);
    assert_eq!(remaining, 1);
    assert!(!became_anonymous);
    assert!(rt.get_user(beta.account_id.as_ref()).is_none());
    assert!(rt.get_user(alpha.account_id.as_ref()).is_some());
}
