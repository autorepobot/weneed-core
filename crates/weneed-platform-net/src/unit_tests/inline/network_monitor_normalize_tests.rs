// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn hidden_fixed_binding_loss_cannot_restore_an_old_lease(
    interface_deleted: bool,
    discontinuous: bool,
) {
    let (mut reducer, authority) = fixed_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let old_identity = old.path().interface_identity().unwrap().clone();
    let old_scope = authority.resolver_scope();
    let mut missing = fixed_baseline();
    missing[1].facts.remove("a");
    if interface_deleted {
        missing[0].facts.remove("luid:0000000000000001");
    }
    let expected = if discontinuous {
        missing.remove(2);
        NetworkSourceError::Discontinuous
    } else {
        missing[2].completeness = Completeness::Unknown;
        missing[2].facts.clear();
        NetworkSourceError::Unknown
    };
    assert_eq!(
        reducer.apply(observation(3, missing), discontinuous),
        Err(expected)
    );
    let confirmed = reducer
        .confirmed_binding_loss()
        .expect("confirmed negative binding fact");
    assert_eq!(confirmed.interface_identity, old_identity);
    assert_eq!(confirmed.local_address, Ipv4Addr::LOCALHOST);
    assert_eq!(
        (confirmed.source_epoch, confirmed.observed_sequence),
        (1, 3)
    );
    // An unpublished mixed observation retains the established authority.
    assert_eq!(authority.resolver_scope(), old_scope);
    assert!(!old.is_cancelled());
    let restored = reducer
        .apply(observation(4, fixed_baseline()), true)
        .unwrap();
    assert!(reducer.confirmed_binding_loss().is_none());
    authority.apply_snapshot(restored).unwrap();
    assert!(
        old.is_cancelled(),
        "confirmed binding loss was forgotten across an unpublished observation"
    );
    assert!(authority.publish_candidate(&old).is_err());
    assert!(authority.publish_resolution(old_scope, || ()).is_err());
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert!(fresh.path().interface_identity().unwrap().incarnation > old_identity.incarnation);
    assert!(!fresh.is_cancelled());
    authority.publish_candidate(&fresh).unwrap();
    drop((old, fresh));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn fixed_interface_loss_during_route_unknown_is_not_erased_by_same_identity_restore() {
    hidden_fixed_binding_loss_cannot_restore_an_old_lease(true, false);
}

#[test]
fn fixed_source_address_loss_during_route_unknown_is_not_erased_by_restore() {
    hidden_fixed_binding_loss_cannot_restore_an_old_lease(false, false);
}

#[test]
fn fixed_interface_loss_during_discontinuous_query_is_not_erased_by_restore() {
    hidden_fixed_binding_loss_cannot_restore_an_old_lease(true, true);
}

#[test]
fn fixed_source_address_loss_during_discontinuous_query_is_not_erased_by_restore() {
    hidden_fixed_binding_loss_cannot_restore_an_old_lease(false, true);
}

fn fixed_baseline() -> Vec<ScopeSnapshot> {
    let mut scopes = baseline();
    let interfaces = &mut scopes[0].facts;
    for (luid, index, guid) in [
        (1, 11, "11111111-1111-1111-1111-111111111111"),
        (2, 22, "22222222-2222-2222-2222-222222222222"),
    ] {
        let interface = interfaces.get_mut(&format!("luid:{luid:016x}")).unwrap();
        interface.insert("luid".into(), format!("{luid:016x}"));
        interface.insert("if_index".into(), index.to_string());
        interface.insert("guid".into(), guid.into());
    }
    scopes
}

fn fixed_reducer() -> (NetworkFactReducer, crate::NetworkAuthority) {
    let mut reducer = NetworkFactReducer::default();
    reducer
        .apply(observation(1, fixed_baseline()), false)
        .unwrap();
    reducer.pin_fixed_ipv4(11, Ipv4Addr::LOCALHOST).unwrap();
    let snapshot = reducer
        .apply(observation(2, fixed_baseline()), false)
        .unwrap();
    (
        reducer,
        crate::NetworkAuthority::from_snapshot(snapshot).unwrap(),
    )
}

fn follow_reducer() -> (NetworkFactReducer, crate::NetworkAuthority) {
    let mut reducer = NetworkFactReducer::default();
    reducer.follow_system_ipv4(99).unwrap();
    let snapshot = reducer
        .apply(observation(1, fixed_baseline()), true)
        .unwrap();
    let authority = crate::NetworkAuthority::from_snapshot(snapshot).unwrap();
    authority.set_selection_knowledge_required(true);
    (reducer, authority)
}

fn single_follow_scopes(luid: u64) -> Vec<ScopeSnapshot> {
    let mut scopes = fixed_baseline();
    scopes[0].facts = BTreeMap::from([(
        format!("luid:{luid:016x}"),
        fact(&[
            ("luid", &format!("{luid:016x}")),
            ("if_index", "11"),
            ("guid", &format!("00000000-0000-0000-0000-{luid:012x}")),
            ("oper_status", "1"),
            ("ipv4_metric", "0"),
        ]),
    )]);
    scopes[1].facts = BTreeMap::from([(
        "a".into(),
        fact(&[
            ("luid", &format!("{luid:016x}")),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "127.0.0.1"),
        ]),
    )]);
    route_to(&mut scopes, luid);
    scopes
}

#[test]
fn follow_partial_index_reuse_stays_closed_until_trusted_reconciliation() {
    let (mut reducer, authority) = follow_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let partial = scope(
        FactScope::Interface,
        Completeness::Partial,
        BTreeMap::from([(
            "luid:0000000000000003".into(),
            fact(&[
                ("luid", "0000000000000003"),
                ("if_index", "11"),
                ("guid", "33333333-3333-3333-3333-333333333333"),
                ("oper_status", "1"),
                ("ipv4_metric", "0"),
            ]),
        )]),
    );
    let snapshot = reducer.apply(observation(2, vec![partial]), false).unwrap();
    let mut late_loss = reducer.confirmed_binding_losses()[0].clone();
    authority.apply_snapshot(snapshot).unwrap();
    assert!(old.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    assert!(
        reducer.scopes[&FactScope::Interface]
            .facts
            .contains_key("luid:0000000000000001")
    );
    let empty = scope(FactScope::Interface, Completeness::Partial, BTreeMap::new());
    authority
        .apply_snapshot(reducer.apply(observation(3, vec![empty]), false).unwrap())
        .unwrap();
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    let unknown = scope(FactScope::Route, Completeness::Unknown, BTreeMap::new());
    assert_eq!(
        reducer.apply(observation(4, vec![unknown]), false),
        Err(NetworkSourceError::Unknown)
    );
    authority
        .note_source_error(NetworkSourceError::Unknown)
        .unwrap();
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    authority
        .apply_snapshot(
            reducer
                .apply(observation(5, single_follow_scopes(3)), true)
                .unwrap(),
        )
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert_eq!(fresh.path().id, PathId(3));
    late_loss.observed_sequence = 100;
    assert!(
        !authority
            .revoke_confirmed_binding(late_loss)
            .unwrap()
            .accepted
    );
    authority.publish_candidate(&fresh).unwrap();
    assert!(authority.publish_candidate(&old).is_err());
}

#[test]
fn follow_complete_interface_loss_does_not_revive_retained_address_facts() {
    let (mut reducer, authority) = follow_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut interfaces = fixed_baseline().remove(0);
    interfaces.facts.remove("luid:0000000000000001");
    let snapshot = reducer
        .apply(observation(2, vec![interfaces]), false)
        .unwrap();
    assert!(snapshot.paths.iter().all(|path| path.id != PathId(1)));
    authority.apply_snapshot(snapshot).unwrap();
    assert!(old.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    authority
        .apply_snapshot(
            reducer
                .apply(observation(3, fixed_baseline()), true)
                .unwrap(),
        )
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert!(
        fresh.path().interface_identity().unwrap().incarnation
            > old.path().interface_identity().unwrap().incarnation
    );
    authority.publish_candidate(&fresh).unwrap();
    assert!(authority.publish_candidate(&old).is_err());
}

#[test]
fn follow_duplicate_address_negative_fact_cannot_select_an_old_positive_copy() {
    let (mut reducer, authority) = follow_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let partial = scope(
        FactScope::Address,
        Completeness::Partial,
        BTreeMap::from([(
            "same-address-negative".into(),
            fact(&[
                ("luid", "0000000000000001"),
                ("family", "2"),
                ("dad_state", "1"),
                ("address", "127.0.0.1"),
            ]),
        )]),
    );
    authority
        .apply_snapshot(reducer.apply(observation(2, vec![partial]), false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    authority
        .apply_snapshot(
            reducer
                .apply(observation(3, vec![fixed_baseline().remove(1)]), false)
                .unwrap(),
        )
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert!(
        fresh.path().interface_identity().unwrap().incarnation
            > old.path().interface_identity().unwrap().incarnation
    );
    assert!(!fresh.is_cancelled());
    assert!(old.is_cancelled());
}

#[test]
fn follow_interface_churn_retains_current_paths_and_never_reuses_evicted_generations() {
    let mut reducer = NetworkFactReducer::default();
    reducer.follow_system_ipv4(99).unwrap();
    let authority = crate::NetworkAuthority::from_snapshot(
        reducer
            .apply(observation(1, single_follow_scopes(1)), true)
            .unwrap(),
    )
    .unwrap();
    let pending = authority.begin_candidate().unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let rounds = crate::network_authority::MAX_CONFIRMED_BINDING_LOSSES as u64 * 2 + 3;
    for sequence in 2..=rounds {
        authority
            .apply_snapshot(
                reducer
                    .apply(observation(sequence, single_follow_scopes(sequence)), true)
                    .unwrap(),
            )
            .unwrap();
        let follow = reducer.follow.as_ref().unwrap();
        assert_eq!(follow.paths.len(), 1);
        assert!(follow.confirmed_losses.len() <= 1);
        assert_eq!(
            follow.paths.keys().copied().collect::<Vec<_>>(),
            vec![PathId(sequence)]
        );
    }
    authority
        .apply_snapshot(
            reducer
                .apply(observation(rounds + 1, single_follow_scopes(1)), true)
                .unwrap(),
        )
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert_eq!(fresh.path().id, old.path().id);
    assert!(fresh.path().interface_identity().unwrap().incarnation > rounds);
    assert!(old.is_cancelled());
    assert!(authority.commit_candidate(pending).is_err());
    authority.publish_candidate(&fresh).unwrap();
    let old_identity = old.path().interface_identity().unwrap().clone();
    assert!(
        !authority
            .revoke_confirmed_binding(ConfirmedBindingLoss {
                interface_identity: old_identity,
                local_address: Ipv4Addr::LOCALHOST,
                source_epoch: 1,
                observed_sequence: rounds + 100,
            })
            .unwrap()
            .accepted
    );
    assert!(!fresh.is_cancelled());
}

#[test]
fn follow_repeated_unavailable_observations_do_not_allocate_new_incarnations() {
    let (mut reducer, authority) = follow_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let identity = old.path().interface_identity().unwrap().clone();
    let mut down = fixed_baseline();
    down[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("oper_status".into(), "2".into());
    for sequence in 2..=100 {
        let snapshot = reducer
            .apply(observation(sequence, down.clone()), true)
            .unwrap();
        let path = snapshot
            .paths
            .iter()
            .find(|path| path.id == PathId(1))
            .unwrap();
        assert!(!path.available);
        assert_eq!(
            path.interface_identity().unwrap().incarnation,
            identity.incarnation
        );
        authority.apply_snapshot(snapshot).unwrap();
    }
    assert!(old.is_cancelled());
    authority
        .apply_snapshot(
            reducer
                .apply(observation(101, fixed_baseline()), true)
                .unwrap(),
        )
        .unwrap();
    assert!(
        authority
            .begin_candidate()
            .unwrap()
            .path()
            .interface_identity()
            .unwrap()
            .incarnation
            > identity.incarnation
    );
}

#[test]
fn follow_binding_capacity_fits_one_complete_atomic_loss_batch() {
    let limit = crate::network_authority::MAX_CONFIRMED_BINDING_LOSSES;
    let many = |count: usize| {
        let mut scopes = single_follow_scopes(1);
        scopes[1].facts.clear();
        for index in 1..=count {
            let third = u8::try_from(index / 256).unwrap();
            let fourth = u8::try_from(index % 256).unwrap();
            let address = Ipv4Addr::new(192, 0, third, fourth);
            scopes[1].facts.insert(
                format!("address-{index:05}"),
                fact(&[
                    ("luid", "0000000000000001"),
                    ("family", "2"),
                    ("dad_state", "4"),
                    ("address", &address.to_string()),
                ]),
            );
        }
        scopes
    };
    let mut reducer = NetworkFactReducer::default();
    reducer.follow_system_ipv4(99).unwrap();
    assert_eq!(
        reducer.apply(observation(1, many(limit + 1)), true),
        Err(NetworkSourceError::Incomplete)
    );
    assert!(reducer.follow.as_ref().unwrap().paths.is_empty());
    let authority = crate::NetworkAuthority::from_snapshot(
        reducer.apply(observation(2, many(limit)), true).unwrap(),
    )
    .unwrap();
    authority.set_selection_knowledge_required(true);
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut missing = many(0);
    missing[2].completeness = Completeness::Unknown;
    assert_eq!(
        reducer.apply(observation(3, missing), false),
        Err(NetworkSourceError::Unknown)
    );
    let losses = reducer.confirmed_binding_losses();
    assert_eq!(losses.len(), limit);
    authority
        .note_source_error(NetworkSourceError::Unknown)
        .unwrap();
    assert_eq!(
        authority
            .revoke_confirmed_bindings(losses)
            .unwrap()
            .confirmed_binding_losses,
        limit
    );
    assert!(old.is_cancelled());
    authority
        .apply_snapshot(
            reducer
                .apply(observation(4, single_follow_scopes(1)), true)
                .unwrap(),
        )
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert!(!fresh.is_cancelled());
    assert!(
        fresh.path().interface_identity().unwrap().incarnation
            > old.path().interface_identity().unwrap().incarnation
    );
}

fn route_to(scopes: &mut [ScopeSnapshot], luid: u64) {
    scopes[2].facts.clear();
    scopes[2].facts.insert(
        "default-follow".into(),
        fact(&[
            ("luid", &format!("{luid:016x}")),
            ("destination", "0.0.0.0"),
            ("destination_prefix_length", "0"),
            ("metric", "10"),
        ]),
    );
}

#[test]
fn follow_switch_retains_a_and_unrelated_c_does_not_rebuild_stable_b() {
    let (mut reducer, authority) = follow_reducer();
    let old_a = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let old_identity = old_a.path().interface_identity().unwrap().clone();
    let mut switched = fixed_baseline();
    route_to(&mut switched, 2);
    let snapshot = reducer.apply(observation(2, switched), false).unwrap();
    assert_eq!(snapshot.default_ipv4, Some(PathId(2)));
    assert_eq!(snapshot.paths.len(), 2);
    let outcome = authority.apply_snapshot(snapshot).unwrap();
    assert!(outcome.selection_changed);
    assert!(!old_a.is_cancelled());
    authority.with_path_lease_admission(&old_a, || ()).unwrap();
    let stable_b = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let scope_b = authority.resolver_scope();
    let mut unrelated = fixed_baseline();
    route_to(&mut unrelated, 2);
    unrelated[0].facts.insert(
        "luid:0000000000000003".into(),
        fact(&[
            ("luid", "0000000000000003"),
            ("if_index", "33"),
            ("guid", "33333333-3333-3333-3333-333333333333"),
            ("oper_status", "1"),
            ("ipv4_metric", "0"),
        ]),
    );
    unrelated[1].facts.insert(
        "c".into(),
        fact(&[
            ("luid", "0000000000000003"),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "127.0.0.3"),
        ]),
    );
    let snapshot = reducer.apply(observation(3, unrelated), false).unwrap();
    authority.apply_snapshot(snapshot).unwrap();
    assert_eq!(authority.resolver_scope(), scope_b);
    authority.publish_candidate(&stable_b).unwrap();
    authority.admit_follow_default(&stable_b).unwrap();
    assert!(!old_a.is_cancelled());
    assert_eq!(old_a.path().interface_identity().unwrap(), &old_identity);
}

#[test]
fn follow_mixed_unknown_revokes_same_sequence_batch_and_recovery_reopens() {
    let (mut reducer, authority) = follow_reducer();
    let old_a = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let old_incarnation = old_a.path().interface_identity().unwrap().incarnation;
    let mut switched = fixed_baseline();
    route_to(&mut switched, 2);
    let snapshot = reducer.apply(observation(2, switched), false).unwrap();
    authority.apply_snapshot(snapshot).unwrap();
    let stable_b = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let scope_b = authority.resolver_scope();
    let mut missing = fixed_baseline();
    route_to(&mut missing, 2);
    missing[0].facts.remove("luid:0000000000000001");
    missing[1].facts.remove("a");
    missing[2].completeness = Completeness::Unknown;
    assert_eq!(
        reducer.apply(observation(3, missing), false).unwrap_err(),
        NetworkSourceError::Unknown
    );
    let losses = reducer.confirmed_binding_losses();
    assert_eq!(losses.len(), 1);
    authority
        .note_source_error(NetworkSourceError::Unknown)
        .unwrap();
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        crate::NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    let outcome = authority.revoke_confirmed_bindings(losses).unwrap();
    assert_eq!(outcome.confirmed_binding_losses, 1);
    assert!(old_a.is_cancelled());
    assert!(!stable_b.is_cancelled());
    assert_eq!(authority.resolver_scope(), scope_b);
    authority
        .with_path_lease_admission(&stable_b, || ())
        .unwrap();
    let mut recovered = fixed_baseline();
    route_to(&mut recovered, 2);
    let snapshot = reducer
        .apply(observation(4, recovered.clone()), false)
        .unwrap();
    authority.apply_snapshot(snapshot).unwrap();
    assert_eq!(authority.snapshot().selection_error, None);
    authority.begin_candidate().unwrap();
    let restored = reducer.apply(observation(5, recovered), false).unwrap();
    let restored_a = restored
        .paths
        .iter()
        .find(|path| path.id == PathId(1))
        .unwrap();
    assert!(restored_a.interface_identity().unwrap().incarnation > old_incarnation);
}

#[test]
fn follow_identity_reuse_source_epoch_and_self_tun_are_fenced() {
    let (mut reducer, authority) = follow_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let old_incarnation = old.path().interface_identity().unwrap().incarnation;
    let mut self_tun = fixed_baseline();
    self_tun[0].facts.insert(
        "luid:0000000000000063".into(),
        fact(&[
            ("luid", "0000000000000063"),
            ("if_index", "99"),
            ("guid", "99999999-9999-9999-9999-999999999999"),
            ("oper_status", "1"),
            ("ipv4_metric", "0"),
        ]),
    );
    self_tun[1].facts.insert(
        "self-tun-address".into(),
        fact(&[
            ("luid", "0000000000000063"),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "198.18.240.1"),
        ]),
    );
    self_tun[2].facts.insert(
        "self-tun-default".into(),
        fact(&[
            ("luid", "0000000000000063"),
            ("destination", "0.0.0.0"),
            ("destination_prefix_length", "0"),
            ("metric", "0"),
        ]),
    );
    let snapshot = reducer.apply(observation(2, self_tun), false).unwrap();
    assert_eq!(snapshot.default_ipv4, Some(PathId(1)));
    assert!(snapshot.paths.iter().all(|path| path.id != PathId(99)));
    let mut reused = fixed_baseline();
    reused[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("guid".into(), "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into());
    let snapshot = reducer.apply(observation(3, reused), false).unwrap();
    let replacement = snapshot
        .paths
        .iter()
        .find(|path| path.id == PathId(1))
        .unwrap();
    assert!(replacement.interface_identity().unwrap().incarnation > old_incarnation);
    authority.apply_snapshot(snapshot).unwrap();
    assert!(old.is_cancelled());
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let next_epoch = Observation {
        epoch: 2,
        sequence: 1,
        scopes: fixed_baseline(),
    };
    let snapshot = reducer.apply(next_epoch, true).unwrap();
    assert_eq!(snapshot.source_epoch, 2);
    authority.apply_snapshot(snapshot).unwrap();
    assert!(fresh.is_cancelled());
}

#[test]
fn fixed_interface_ignores_default_other_addresses_and_resolvers() {
    let (mut reducer, authority) = fixed_reducer();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let initial_scope = authority.resolver_scope();
    let mut scopes = fixed_baseline();
    scopes[2]
        .facts
        .get_mut("route-a")
        .unwrap()
        .insert("luid".into(), "0000000000000002".into());
    scopes[1]
        .facts
        .get_mut("b")
        .unwrap()
        .insert("address".into(), "127.0.0.8".into());
    scopes[3].facts.insert(
        "resolver-b".into(),
        fact(&[("luid", "0000000000000002"), ("address", "1.1.1.1")]),
    );
    authority
        .apply_snapshot(reducer.apply(observation(3, scopes), false).unwrap())
        .unwrap();
    assert_eq!(authority.resolver_scope(), initial_scope);
    authority.publish_candidate(&lease).unwrap();
    authority.admit_follow_default(&lease).unwrap();
    let next = authority.begin_candidate().unwrap();
    assert_eq!(next.path().id, PathId(1));
    assert_eq!(next.path().local_address, Some(Ipv4Addr::LOCALHOST.into()));
    assert!(!lease.is_cancelled());
}

#[test]
fn fixed_source_wrong_owner_and_invalid_configuration_fail_before_admission() {
    let mut reducer = NetworkFactReducer::default();
    reducer
        .apply(observation(1, fixed_baseline()), false)
        .unwrap();
    assert_eq!(
        reducer.pin_fixed_ipv4(11, Ipv4Addr::new(127, 0, 0, 2)),
        Err(NetworkAdmissionError::FixedSourceAddressUnavailable)
    );
    assert_eq!(
        reducer.pin_fixed_ipv4(99, Ipv4Addr::LOCALHOST),
        Err(NetworkAdmissionError::FixedInterfaceUnavailable)
    );
    for (index, address) in [
        (0, Ipv4Addr::LOCALHOST),
        (0x0100_0000, Ipv4Addr::LOCALHOST),
        (11, Ipv4Addr::UNSPECIFIED),
        (11, Ipv4Addr::BROADCAST),
        (11, Ipv4Addr::new(224, 0, 0, 1)),
    ] {
        assert_eq!(
            reducer.pin_fixed_ipv4(index, address),
            Err(NetworkAdmissionError::InvalidSource)
        );
    }
}

#[test]
fn fixed_initial_down_interface_has_interface_failure_not_address_failure() {
    let mut scopes = fixed_baseline();
    scopes[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("oper_status".into(), "2".into());
    let mut reducer = NetworkFactReducer::default();
    reducer.apply(observation(1, scopes), false).unwrap();
    assert_eq!(
        reducer.pin_fixed_ipv4(11, Ipv4Addr::LOCALHOST),
        Err(NetworkAdmissionError::FixedInterfaceUnavailable)
    );
    assert!(reducer.fixed_identity().is_none());
}

#[test]
fn malformed_fixed_interface_with_unknown_scope_cannot_invent_binding_loss() {
    for (field, value) in [
        ("guid", None),
        ("guid", Some("not-a-guid")),
        ("if_index", None),
        ("if_index", Some("invalid")),
        ("if_index", Some("4294967296")),
        ("luid", Some("not-hex")),
        ("luid", Some("0000000000000003")),
        ("oper_status", None),
        ("oper_status", Some("invalid")),
        ("oper_status", Some("0")),
    ] {
        let (mut reducer, authority) = fixed_reducer();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let old_scope = authority.resolver_scope();
        let mut malformed = fixed_baseline();
        let interface = malformed[0].facts.get_mut("luid:0000000000000001").unwrap();
        if let Some(value) = value {
            interface.insert(field.into(), value.into());
        } else {
            interface.remove(field);
        }
        malformed[2] = scope(FactScope::Route, Completeness::Unknown, BTreeMap::new());
        // A preceding valid negative fact must also roll back when another
        // field in this same observation is malformed.
        malformed[1].facts.remove("a");
        malformed.swap(0, 1);
        assert_eq!(
            reducer.apply(observation(3, malformed), false),
            Err(NetworkSourceError::Invalid),
            "accepted malformed {field}"
        );
        assert!(reducer.confirmed_binding_loss().is_none());
        assert_eq!(reducer.fixed_identity().unwrap().incarnation, 1);
        let recovered = reducer
            .apply(observation(3, fixed_baseline()), true)
            .unwrap();
        authority.apply_snapshot(recovered).unwrap();
        assert_eq!(authority.resolver_scope(), old_scope);
        authority.publish_candidate(&lease).unwrap();
        assert!(!lease.is_cancelled());
    }
}

#[test]
fn fixed_partial_index_reuse_invalidates_without_inventing_old_interface_deletion() {
    let (mut reducer, authority) = fixed_reducer();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let partial = vec![scope(
        FactScope::Interface,
        Completeness::Partial,
        BTreeMap::from([(
            "luid:0000000000000003".into(),
            fact(&[
                ("luid", "0000000000000003"),
                ("if_index", "11"),
                ("guid", "33333333-3333-3333-3333-333333333333"),
                ("oper_status", "1"),
                ("ipv4_metric", "0"),
            ]),
        )]),
    )];
    authority
        .apply_snapshot(reducer.apply(observation(3, partial), false).unwrap())
        .unwrap();
    assert!(lease.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    let retained = &reducer.scopes[&FactScope::Interface].facts;
    assert!(retained.contains_key("luid:0000000000000001"));
    assert!(retained.contains_key("luid:0000000000000003"));
    authority
        .apply_snapshot(
            reducer
                .apply(observation(4, fixed_baseline()), true)
                .unwrap(),
        )
        .unwrap();
    let next = authority.begin_candidate().unwrap();
    assert_eq!(next.path().interface_identity().unwrap().incarnation, 2);
    assert!(authority.publish_candidate(&lease).is_err());
}

#[test]
fn fixed_configured_secondary_address_is_the_exact_lease_source() {
    let mut scopes = fixed_baseline();
    scopes[1].facts.insert(
        "secondary".into(),
        fact(&[
            ("luid", "0000000000000001"),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "127.0.0.9"),
        ]),
    );
    let mut reducer = NetworkFactReducer::default();
    reducer
        .apply(observation(1, scopes.clone()), false)
        .unwrap();
    reducer
        .pin_fixed_ipv4(11, Ipv4Addr::new(127, 0, 0, 9))
        .unwrap();
    let authority = crate::NetworkAuthority::from_snapshot(
        reducer.apply(observation(2, scopes), false).unwrap(),
    )
    .unwrap();
    let candidate = authority.begin_candidate().unwrap();
    assert_eq!(
        candidate.path().local_address,
        Some(Ipv4Addr::new(127, 0, 0, 9).into())
    );
    assert_eq!(
        candidate.path().additional_local_addresses(),
        [] as [std::net::IpAddr; 0]
    );
    let snapshot = authority.snapshot();
    assert_eq!(snapshot.selected_path.as_ref(), Some(candidate.path()));
    assert_eq!(snapshot.paths, vec![candidate.path().clone()]);
}

#[test]
fn fixed_address_loss_retires_lease_and_restore_requires_a_new_lease() {
    let (mut reducer, authority) = fixed_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut scopes = fixed_baseline();
    scopes[1].facts.remove("a");
    authority
        .apply_snapshot(reducer.apply(observation(3, scopes), false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    authority
        .apply_snapshot(
            reducer
                .apply(observation(4, fixed_baseline()), false)
                .unwrap(),
        )
        .unwrap();
    assert!(old.is_cancelled());
    assert!(authority.publish_candidate(&old).is_err());
    let new = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&new).unwrap();
    assert!(!new.is_cancelled());
    drop((old, new));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn fixed_expired_address_is_unavailable_without_lifetime_countdown_churn() {
    let (mut reducer, authority) = fixed_reducer();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let initial = authority.resolver_scope();
    let mut scopes = fixed_baseline();
    scopes[1]
        .facts
        .get_mut("a")
        .unwrap()
        .insert("valid_lifetime_nonzero".into(), "true".into());
    authority
        .apply_snapshot(
            reducer
                .apply(observation(3, scopes.clone()), false)
                .unwrap(),
        )
        .unwrap();
    assert_eq!(authority.resolver_scope(), initial);
    scopes[1]
        .facts
        .get_mut("a")
        .unwrap()
        .insert("valid_lifetime_nonzero".into(), "false".into());
    authority
        .apply_snapshot(reducer.apply(observation(4, scopes), false).unwrap())
        .unwrap();
    assert!(lease.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
}

#[test]
fn fixed_deleted_interface_index_reuse_does_not_repin_and_reappearance_has_new_incarnation() {
    let (mut reducer, authority) = fixed_reducer();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let initial = old.path().interface_identity().unwrap().clone();
    let mut reused = fixed_baseline();
    reused[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("guid".into(), "33333333-3333-3333-3333-333333333333".into());
    authority
        .apply_snapshot(reducer.apply(observation(3, reused), false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    authority
        .apply_snapshot(
            reducer
                .apply(observation(4, fixed_baseline()), false)
                .unwrap(),
        )
        .unwrap();
    let new = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let identity = new.path().interface_identity().unwrap();
    assert_eq!(identity.guid, initial.guid);
    assert_eq!(identity.incarnation, initial.incarnation + 1);
    assert!(old.is_cancelled());
    assert_eq!(reducer.fixed_identity(), Some(identity.clone()));
}

#[test]
fn fixed_partial_unknown_old_notifications_and_discontinuity_preserve_their_contracts() {
    let (mut reducer, authority) = fixed_reducer();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let partial = vec![scope(
        FactScope::Interface,
        Completeness::Partial,
        BTreeMap::new(),
    )];
    authority
        .apply_snapshot(
            reducer
                .apply(observation(3, partial.clone()), false)
                .unwrap(),
        )
        .unwrap();
    assert!(!lease.is_cancelled());
    assert_eq!(
        reducer.apply(observation(3, fixed_baseline()), false),
        Err(NetworkSourceError::Invalid)
    );
    assert_eq!(
        reducer.apply(observation(4, partial), true),
        Err(NetworkSourceError::Discontinuous)
    );
    let unknown = vec![scope(
        FactScope::Interface,
        Completeness::Unknown,
        BTreeMap::new(),
    )];
    assert_eq!(
        reducer.apply(observation(5, unknown), false),
        Err(NetworkSourceError::Unknown)
    );
    assert!(reducer.confirmed_binding_loss().is_none());
    assert!(!lease.is_cancelled());
    authority
        .apply_snapshot(
            reducer
                .apply(observation(6, fixed_baseline()), true)
                .unwrap(),
        )
        .unwrap();
    authority.publish_candidate(&lease).unwrap();
}

#[test]
fn fixed_source_new_epoch_retires_identical_binding_and_old_answers() {
    let (mut reducer, authority) = fixed_reducer();
    let old_scope = authority.resolver_scope();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut next_source = observation(1, fixed_baseline());
    next_source.epoch = 2;
    authority
        .apply_snapshot(reducer.apply(next_source, false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert!(authority.publish_resolution(old_scope, || ()).is_err());
    assert!(authority.publish_candidate(&old).is_err());
    let next = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert_eq!(next.path().interface_identity().unwrap().source_epoch, 2);
    assert!(!next.is_cancelled());
}

#[test]
fn fixed_authorities_have_separate_selection_and_stop_ownership() {
    let (_, first) = fixed_reducer();
    let mut reducer = NetworkFactReducer::default();
    reducer
        .apply(observation(1, fixed_baseline()), false)
        .unwrap();
    reducer
        .pin_fixed_ipv4(22, Ipv4Addr::new(127, 0, 0, 2))
        .unwrap();
    let second = crate::NetworkAuthority::from_snapshot(
        reducer
            .apply(observation(2, fixed_baseline()), false)
            .unwrap(),
    )
    .unwrap();
    let first_lease = first
        .commit_candidate(first.begin_candidate().unwrap())
        .unwrap();
    let second_lease = second
        .commit_candidate(second.begin_candidate().unwrap())
        .unwrap();
    first.stop();
    assert!(first_lease.is_cancelled());
    assert!(!second_lease.is_cancelled());
    assert_eq!(second_lease.path().id, PathId(2));
    second.publish_candidate(&second_lease).unwrap();
    assert!(second.publish_candidate(&first_lease).is_err());
}

fn fact(values: &[(&str, &str)]) -> BTreeMap<String, String> {
    values
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect()
}
fn scope(
    scope: FactScope,
    completeness: Completeness,
    facts: BTreeMap<String, BTreeMap<String, String>>,
) -> ScopeSnapshot {
    ScopeSnapshot {
        scope,
        completeness,
        facts,
        query_scope: "injected enumeration".into(),
    }
}
fn baseline() -> Vec<ScopeSnapshot> {
    vec![
        scope(
            FactScope::Interface,
            Completeness::Complete,
            BTreeMap::from([
                (
                    "luid:0000000000000001".into(),
                    fact(&[("oper_status", "1"), ("ipv4_metric", "0")]),
                ),
                (
                    "luid:0000000000000002".into(),
                    fact(&[("oper_status", "1"), ("ipv4_metric", "0")]),
                ),
            ]),
        ),
        scope(
            FactScope::Address,
            Completeness::Complete,
            BTreeMap::from([
                (
                    "a".into(),
                    fact(&[
                        ("luid", "0000000000000001"),
                        ("family", "2"),
                        ("dad_state", "4"),
                        ("address", "127.0.0.1"),
                    ]),
                ),
                (
                    "b".into(),
                    fact(&[
                        ("luid", "0000000000000002"),
                        ("family", "2"),
                        ("dad_state", "4"),
                        ("address", "127.0.0.2"),
                    ]),
                ),
            ]),
        ),
        scope(
            FactScope::Route,
            Completeness::Complete,
            BTreeMap::from([(
                "route-a".into(),
                fact(&[
                    ("luid", "0000000000000001"),
                    ("destination", "0.0.0.0"),
                    ("destination_prefix_length", "0"),
                    ("metric", "10"),
                ]),
            )]),
        ),
        scope(FactScope::Resolver, Completeness::Complete, BTreeMap::new()),
    ]
}
fn observation(sequence: u64, scopes: Vec<ScopeSnapshot>) -> Observation {
    Observation {
        epoch: 1,
        sequence,
        scopes,
    }
}

#[test]
fn unknown_retains_authority_partial_merges_and_complete_deletes() {
    let mut facts = NetworkFactReducer::default();
    let authority = crate::NetworkAuthority::from_snapshot(
        facts.apply(observation(1, baseline()), true).unwrap(),
    )
    .unwrap();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert_eq!(
        facts.apply(
            observation(
                2,
                vec![scope(
                    FactScope::Address,
                    Completeness::Unknown,
                    BTreeMap::new()
                )]
            ),
            false
        ),
        Err(NetworkSourceError::Unknown)
    );
    assert!(!lease.is_cancelled());
    let mut addresses = baseline().remove(1);
    addresses.facts.remove("a");
    addresses.completeness = Completeness::Partial;
    let partial = facts
        .apply(observation(3, vec![addresses.clone()]), false)
        .unwrap();
    assert_eq!(partial.paths.len(), 2);
    authority.apply_snapshot(partial).unwrap();
    assert!(!lease.is_cancelled());
    addresses.completeness = Completeness::Complete;
    let deleted = facts.apply(observation(4, vec![addresses]), false).unwrap();
    authority.apply_snapshot(deleted).unwrap();
    assert!(lease.is_cancelled());
}

#[test]
fn same_interface_address_replacement_retains_usable_bindings_and_retires_removed_ones() {
    let mut facts = NetworkFactReducer::default();
    let authority = crate::NetworkAuthority::from_snapshot(
        facts.apply(observation(1, baseline()), true).unwrap(),
    )
    .unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut addresses = baseline().remove(1);
    addresses
        .facts
        .get_mut("a")
        .unwrap()
        .insert("dad_state".into(), "3".into());
    addresses.facts.insert(
        "a-new".into(),
        fact(&[
            ("luid", "0000000000000001"),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "127.0.0.4"),
        ]),
    );
    authority
        .apply_snapshot(
            facts
                .apply(observation(2, vec![addresses.clone()]), false)
                .unwrap(),
        )
        .unwrap();
    let selected = authority.begin_candidate().unwrap();
    assert_eq!(selected.path().id, PathId(1));
    assert_eq!(
        selected.path().local_address,
        Some("127.0.0.4".parse().unwrap())
    );
    assert_eq!(
        selected.path().additional_local_addresses(),
        &["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    assert!(
        !old.is_cancelled(),
        "deprecated source address remains usable"
    );
    let new = authority.commit_candidate(selected).unwrap();
    addresses.facts.remove("a");
    addresses.completeness = Completeness::Partial;
    authority
        .apply_snapshot(
            facts
                .apply(observation(3, vec![addresses.clone()]), false)
                .unwrap(),
        )
        .unwrap();
    assert!(
        !old.is_cancelled(),
        "partial omission cannot remove an address"
    );
    addresses.completeness = Completeness::Complete;
    authority
        .apply_snapshot(facts.apply(observation(4, vec![addresses]), false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert!(!new.is_cancelled());
}

#[test]
fn same_interface_unusable_dad_state_retires_the_old_binding() {
    let mut facts = NetworkFactReducer::default();
    let authority = crate::NetworkAuthority::from_snapshot(
        facts.apply(observation(1, baseline()), true).unwrap(),
    )
    .unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let mut addresses = baseline().remove(1);
    addresses
        .facts
        .get_mut("a")
        .unwrap()
        .insert("dad_state".into(), "2".into());
    addresses.facts.insert(
        "a-new".into(),
        fact(&[
            ("luid", "0000000000000001"),
            ("family", "2"),
            ("dad_state", "4"),
            ("address", "127.0.0.4"),
        ]),
    );
    authority
        .apply_snapshot(facts.apply(observation(2, vec![addresses]), false).unwrap())
        .unwrap();
    assert!(old.is_cancelled());
    assert!(authority.begin_candidate().unwrap().path().available);
}
#[test]
fn overflow_requires_current_complete_query_and_late_observations_are_rejected() {
    let mut facts = NetworkFactReducer::default();
    facts.apply(observation(1, baseline()), true).unwrap();
    let mut partial = baseline();
    partial[0].completeness = Completeness::Partial;
    assert_eq!(
        facts.apply(observation(2, partial), true),
        Err(NetworkSourceError::Discontinuous)
    );
    let recovered = facts.apply(observation(3, baseline()), true).unwrap();
    assert_eq!(recovered.paths.len(), 2);
    assert_eq!(
        facts.apply(observation(3, baseline()), false),
        Err(NetworkSourceError::Invalid)
    );
    assert_eq!(
        facts.apply(observation(2, baseline()), false),
        Err(NetworkSourceError::Invalid)
    );
    let mut newer = observation(1, baseline());
    newer.epoch = 2;
    facts.apply(newer, true).unwrap();
    assert_eq!(
        facts.apply(observation(99, baseline()), false),
        Err(NetworkSourceError::Invalid)
    );
}
#[test]
fn initial_partial_cannot_invent_complete_baseline() {
    let mut facts = NetworkFactReducer::default();
    let mut partial = baseline();
    partial[0].completeness = Completeness::Partial;
    assert_eq!(
        facts.apply(observation(1, partial), false),
        Err(NetworkSourceError::Incomplete)
    );
    assert!(facts.apply(observation(2, baseline()), true).is_ok());
}
#[test]
fn sequence_zero_is_invalid_even_in_a_new_epoch() {
    let mut facts = NetworkFactReducer::default();
    assert_eq!(
        facts.apply(observation(0, baseline()), false),
        Err(NetworkSourceError::Invalid)
    );
    facts.apply(observation(1, baseline()), true).unwrap();
    let mut next = observation(0, baseline());
    next.epoch = 2;
    assert_eq!(facts.apply(next, false), Err(NetworkSourceError::Invalid));
}

fn with_route_b(mut scopes: Vec<ScopeSnapshot>) -> Vec<ScopeSnapshot> {
    scopes[2].facts.insert(
        "route-b".into(),
        fact(&[
            ("luid", "0000000000000002"),
            ("destination", "0.0.0.0"),
            ("destination_prefix_length", "0"),
            ("metric", "20"),
        ]),
    );
    scopes
}

#[test]
fn effective_metric_includes_interface_metric_and_metric_only_refresh_changes_selection() {
    let mut scopes = with_route_b(baseline());
    scopes[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("ipv4_metric".into(), "100".into());
    let mut facts = NetworkFactReducer::default();
    let initial = facts.apply(observation(1, scopes.clone()), true).unwrap();
    assert_eq!(initial.default_ipv4, Some(PathId(2)));
    let authority = crate::NetworkAuthority::from_snapshot(initial).unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    scopes[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("ipv4_metric".into(), "0".into());
    scopes[0].completeness = Completeness::Partial;
    let changed = facts
        .apply(observation(2, vec![scopes[0].clone()]), false)
        .unwrap();
    assert_eq!(changed.default_ipv4, Some(PathId(1)));
    assert!(authority.apply_snapshot(changed).unwrap().selection_changed);
    assert!(!old.is_cancelled());
    scopes[0]
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("oper_status".into(), "0".into());
    let fallback = facts
        .apply(observation(3, vec![scopes[0].clone()]), false)
        .unwrap();
    assert_eq!(fallback.default_ipv4, Some(PathId(2)));
}

#[test]
fn dad_state_excludes_duplicate_and_tentative_addresses_and_prefers_preferred() {
    let mut scopes = with_route_b(baseline());
    scopes[1].facts.insert(
        "00-duplicate".into(),
        fact(&[
            ("luid", "0000000000000001"),
            ("family", "2"),
            ("address", "127.0.0.9"),
            ("dad_state", "2"),
        ]),
    );
    scopes[1].facts.insert(
        "01-deprecated".into(),
        fact(&[
            ("luid", "0000000000000001"),
            ("family", "2"),
            ("address", "127.0.0.8"),
            ("dad_state", "3"),
        ]),
    );
    let mut facts = NetworkFactReducer::default();
    let initial = facts.apply(observation(1, scopes.clone()), true).unwrap();
    assert_eq!(
        initial
            .paths
            .iter()
            .find(|path| path.id == PathId(1))
            .unwrap()
            .local_address,
        Some("127.0.0.1".parse().unwrap())
    );
    scopes[1].facts.remove("01-deprecated");
    scopes[1]
        .facts
        .get_mut("a")
        .unwrap()
        .insert("dad_state".into(), "1".into());
    let changed = facts
        .apply(observation(2, vec![scopes[1].clone()]), false)
        .unwrap();
    assert!(
        !changed
            .paths
            .iter()
            .find(|path| path.id == PathId(1))
            .unwrap()
            .available
    );
    assert_eq!(changed.default_ipv4, Some(PathId(2)));
}

#[test]
fn invalid_observation_cannot_poison_later_scoped_partial_view() {
    let mut facts = NetworkFactReducer::default();
    facts.apply(observation(1, baseline()), true).unwrap();
    let mut bad_interface = baseline().remove(0);
    bad_interface
        .facts
        .get_mut("luid:0000000000000001")
        .unwrap()
        .insert("oper_status".into(), "0".into());
    assert_eq!(
        facts.apply(
            observation(2, vec![bad_interface.clone(), bad_interface]),
            false
        ),
        Err(NetworkSourceError::Invalid)
    );
    let empty_partial = scope(FactScope::Address, Completeness::Partial, BTreeMap::new());
    let retained = facts
        .apply(observation(3, vec![empty_partial.clone()]), false)
        .unwrap();
    assert!(
        retained
            .paths
            .iter()
            .find(|path| path.id == PathId(1))
            .unwrap()
            .available
    );
    let malformed = scope(
        FactScope::Address,
        Completeness::Partial,
        BTreeMap::from([(
            "bad".into(),
            fact(&[
                ("luid", "0000000000000001"),
                ("family", "2"),
                ("address", "bad-ip"),
                ("dad_state", "4"),
            ]),
        )]),
    );
    assert_eq!(
        facts.apply(observation(4, vec![malformed]), false),
        Err(NetworkSourceError::Invalid)
    );
    assert!(
        facts
            .apply(observation(5, vec![empty_partial]), false)
            .is_ok()
    );
}

#[test]
fn unknown_scope_marker_survives_unrelated_partial_until_recovery() {
    let mut facts = NetworkFactReducer::default();
    facts.apply(observation(1, baseline()), true).unwrap();
    assert_eq!(
        facts.apply(
            observation(
                2,
                vec![scope(
                    FactScope::Route,
                    Completeness::Unknown,
                    BTreeMap::new()
                )]
            ),
            false
        ),
        Err(NetworkSourceError::Unknown)
    );
    assert_eq!(
        facts.apply(
            observation(
                3,
                vec![scope(
                    FactScope::Address,
                    Completeness::Partial,
                    BTreeMap::new()
                )]
            ),
            false
        ),
        Err(NetworkSourceError::Unknown)
    );
    assert!(
        facts
            .apply(observation(4, vec![baseline().remove(2)]), false)
            .is_ok()
    );
    assert_eq!(
        facts.apply(observation(5, vec![baseline().remove(0)]), true),
        Err(NetworkSourceError::Discontinuous)
    );
}
