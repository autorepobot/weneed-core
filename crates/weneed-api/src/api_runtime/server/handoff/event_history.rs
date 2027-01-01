// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use crate::api_runtime::tests::test_state;
use crate::event_bus::EventDelivery;

use super::{
    ApiEndpointState, ApiHandoffGuard, ApiHandoffHandle, ApiHandoffSet, ApiPhysicalListener,
    Publication, Replacement, changed_listeners, enter_api_handoff, stage,
};

fn enter(listener: &Arc<ApiPhysicalListener>) -> ApiHandoffGuard {
    enter_api_handoff(Some(&ApiHandoffHandle {
        listeners: vec![Arc::downgrade(listener)],
    }))
}

fn stage_candidate(
    state: &ApiEndpointState,
    set: &ApiHandoffSet,
    replacements: Vec<Replacement>,
) -> watch::Receiver<bool> {
    let (activate, started) = watch::channel(false);
    stage(Publication {
        replacements,
        bridge: Arc::clone(&state.bridge),
        operation_limits: weneed_config_adapter::ManagementOperationLimits::default(),
        listeners: set.handoff_handle(),
        tcp_diagnostics: Weak::new(),
        capability_owner: Weak::new(),
        activate,
    })
    .expect("stage management listeners");
    assert!(!*started.borrow());
    started
}

fn assert_fenced(state: &ApiEndpointState) {
    let bus = &state.bridge.event_bus;
    let mut reconnect = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    assert!(matches!(
        reconnect.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            from_seq: 1,
            ..
        })
    ));
    assert_eq!(reconnect.try_next(), None);
}

#[test]
fn stale_acl_checks_cannot_replace_a_new_owner_or_expose_the_denied_interval() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    let listener = ApiPhysicalListener::in_memory(Arc::clone(&state));
    bus.publish("earlier", "{}".into());
    assert!(listener.set_acl_revoked_if_current(&state, true));
    assert!(state.auth_revoke.is_cancelled());
    assert_fenced(&state);
    let denied = listener.current_state();
    assert!(denied.acl_revoked);
    assert_eq!(denied.auth_gen, state.auth_gen + 1);
    bus.publish("denied", "{}".into());
    assert!(!listener.set_acl_revoked_if_current(&denied, true));
    assert!(listener.set_acl_revoked_if_current(&denied, false));
    let restored = listener.current_state();
    assert!(!restored.acl_revoked);
    assert!(denied.auth_revoke.is_cancelled());
    assert!(!restored.auth_revoke.is_cancelled());
    assert_eq!(restored.auth_gen, denied.auth_gen + 1);
    assert!(!Arc::ptr_eq(&restored.ws_tickets, &denied.ws_tickets));
    let mut cursor = bus.subscribe(Some((None, 1)));
    assert!(matches!(
        cursor.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            from_seq: 2,
            next_seq: 3,
            ..
        })
    ));
    bus.publish("current", "{}".into());
    assert!(!listener.set_acl_revoked_if_current(&state, true));
    assert!(Arc::ptr_eq(&listener.current_state(), &restored));
    assert!(matches!(cursor.try_next(), Some(EventDelivery::Event(r)) if r.kind == "current"));
    assert_eq!(bus.replay_position(), (3, 3));
}

#[test]
fn discarding_a_replacement_preserves_the_original_authority_and_backlog() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    bus.publish("prior", "{}".into());
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    let transition = enter(&old);
    let mut other = (*state).clone();
    other.listen_port += 1;
    let set = ApiHandoffSet {
        listeners: vec![ApiPhysicalListener::in_memory(Arc::new(other))],
    };
    assert!(changed_listeners(&set));
    let staged = stage_candidate(&state, &set, Vec::new());
    transition.discard();
    drop(transition);
    assert!(!*staged.borrow());
    assert!(!state.auth_revoke.is_cancelled());
    assert_eq!(bus.replay_position(), (1, 1));
    assert!(matches!(bus.subscribe(Some((None, 0))).try_next(),
        Some(EventDelivery::Event(r)) if r.kind == "prior"));
}

#[test]
fn removing_or_introducing_the_last_management_entry_fences_old_history() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    bus.publish("prior", "{}".into());
    let retiring = enter(&old).commit();
    assert!(state.auth_revoke.is_cancelled());
    assert_fenced(&state);
    assert!(retiring.finish());
    bus.publish("disabled", "{}".into());

    let mut next = (*state).clone();
    next.renew_revocation();
    let set = ApiHandoffSet {
        listeners: vec![ApiPhysicalListener::in_memory(Arc::new(next))],
    };
    let transition = enter_api_handoff(None);
    let started = stage_candidate(&state, &set, Vec::new());
    assert_eq!(bus.replay_position(), (2, 2));
    assert!(transition.commit().finish());
    assert!(*started.borrow());
    let mut reconnect = bus.subscribe(Some((None, 1)));
    assert!(matches!(
        reconnect.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            from_seq: 2,
            ..
        })
    ));
}

#[test]
fn a_rebound_listener_preserves_history_only_for_the_same_authority() {
    for changed in [false, true] {
        let state = test_state(true, None, &[]);
        let bus = &state.bridge.event_bus;
        let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
        bus.publish("prior", "{}".into());
        let transition = enter(&old);
        old.accept_released();
        let (released, confirmed) = transition.release_for_rebind(Duration::ZERO);
        assert!(confirmed);
        assert!(released.finish());
        assert_eq!(bus.replay_position(), (1, 1));
        let mut next = (*state).clone();
        next.renew_revocation();
        if changed {
            next.auth_fingerprint.client_trust_digest = Some([7; 32]);
        }
        let set = ApiHandoffSet {
            listeners: vec![ApiPhysicalListener::in_memory(Arc::new(next))],
        };
        assert_eq!(changed_listeners(&set), changed);
        let started = stage_candidate(&state, &set, Vec::new());
        assert!(transition.commit().finish());
        assert!(*started.borrow());
        if changed {
            assert_fenced(&state);
        } else {
            assert_eq!(bus.replay_position(), (1, 1));
        }
    }
}

#[test]
fn a_live_authority_change_during_staging_cannot_reopen_a_sealed_epoch() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let initial = Arc::new(AtomicU64::new(1));
    let mut state = (*test_state(true, None, &[])).clone();
    state.server_client_auth_gen_handle = Some(Arc::clone(&initial));
    let state = Arc::new(state);
    let bus = &state.bridge.event_bus;
    bus.publish("before", "{}".into());
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    let transition = enter(&old);
    assert!(old.try_retain());
    let set = ApiHandoffSet {
        listeners: vec![Arc::clone(&old)],
    };
    let mut next = (*state).clone();
    next.server_client_auth_gen_handle = Some(Arc::new(AtomicU64::new(1)));
    let replacement = Replacement {
        physical: Arc::clone(&old),
        previous: Arc::clone(&state),
        next: Arc::new(next),
        auth_changed: false,
        #[cfg(unix)]
        acl_change: None,
    };
    let started = stage_candidate(&state, &set, vec![replacement]);
    // The published verifier rotates after the candidate took its snapshot.
    // Both configuration fingerprints still report generation one.
    initial.store(2, Ordering::Release);
    bus.advance_auth_boundary();
    bus.publish("during", "{}".into());
    let (retiring, ()) = transition.commit_with(|| {
        assert!(state.auth_revoke.is_cancelled());
    });
    assert!(retiring.finish());
    assert!(*started.borrow());
    let active = old.current_state();
    assert!(!active.auth_revoke.is_cancelled());
    assert_ne!(active.auth_gen, state.auth_gen);
    assert!(!Arc::ptr_eq(&active.ws_tickets, &state.ws_tickets));
    let mut resumed = bus.subscribe(Some((None, 1)));
    assert!(matches!(
        resumed.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            from_seq: 2,
            ..
        })
    ));
    assert_eq!(resumed.try_next(), None);
}

#[test]
fn an_acl_transition_during_host_publication_cannot_reinstall_a_revoked_token() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    let transition = enter(&old);
    assert!(old.try_retain());
    let set = ApiHandoffSet {
        listeners: vec![Arc::clone(&old)],
    };
    let replacement = Replacement {
        physical: Arc::clone(&old),
        previous: Arc::clone(&state),
        next: Arc::new((*state).clone()),
        auth_changed: false,
        #[cfg(unix)]
        acl_change: None,
    };
    let started = stage_candidate(&state, &set, vec![replacement]);
    let (retiring, denied) = transition.commit_with(|| {
        assert!(old.set_acl_revoked_if_current(&state, true));
        bus.publish("denied", "{}".into());
        old.current_state()
    });
    assert!(*started.borrow());
    assert!(retiring.finish());
    assert!(denied.auth_revoke.is_cancelled());
    let active = old.current_state();
    assert!(!active.auth_revoke.is_cancelled());
    assert!(active.auth_gen > denied.auth_gen);
    assert!(
        active.acl_revoked,
        "restoration needs a fresh filesystem check"
    );
    assert!(!Arc::ptr_eq(&state.ws_tickets, &active.ws_tickets));
    assert_fenced(&state);
}

#[test]
fn a_reused_listener_revokes_before_host_publication_and_clears_before_activation() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    bus.publish("prior", "{}".into());
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    let transition = enter(&old);
    assert!(old.try_retain());
    let set = ApiHandoffSet {
        listeners: vec![Arc::clone(&old)],
    };
    assert!(!changed_listeners(&set));
    let mut next = (*state).clone();
    next.auth_gen += 1;
    next.renew_revocation();
    next.auth_fingerprint.secret_digest = Some([3; 32]);
    let replacement = Replacement {
        physical: Arc::clone(&old),
        previous: Arc::clone(&state),
        next: Arc::new(next),
        auth_changed: true,
        #[cfg(unix)]
        acl_change: None,
    };
    let started = stage_candidate(&state, &set, vec![replacement]);
    let (retiring, ()) = transition.commit_with(|| {
        assert!(state.auth_revoke.is_cancelled());
        assert!(!*started.borrow());
        assert!(Arc::ptr_eq(&state, &old.current_state()));
        bus.publish("prior", "{}".into());
    });
    assert!(retiring.finish());
    assert!(*started.borrow());
    assert_eq!(old.current_state().auth_gen, state.auth_gen + 1);
    assert!(!old.current_state().auth_revoke.is_cancelled());
    assert_fenced(&state);
    assert!(bus.min_replay_seq() >= 3);
}

#[test]
fn only_committed_handoffs_replace_the_admission_budget_before_the_host_switch() {
    use crate::api_runtime::operations::{Action, AdmissionError, Subject};
    use weneed_config_adapter::ManagementOperationLimits;

    let state = test_state(true, None, &[]);
    let registry = &state.bridge.operations;
    let limits = |registrations| ManagementOperationLimits {
        registrations,
        ..ManagementOperationLimits::default()
    };
    let reserve = || {
        let subject = Subject {
            action: Action::Kick,
            endpoint: "endpoint".into(),
            account: Some("account".into()),
        };
        let fingerprint = registry.request_digest().expect("digest").finish_tag();
        registry.generate(subject, fingerprint)
    };
    let prepare = || {
        let (activate, started) = watch::channel(false);
        stage(Publication {
            replacements: Vec::new(),
            bridge: Arc::clone(&state.bridge),
            operation_limits: limits(1),
            listeners: ApiHandoffHandle::default(),
            tcp_diagnostics: Weak::new(),
            capability_owner: Weak::new(),
            activate,
        })
        .expect("prepare admission change");
        started
    };
    registry.publish_limits(limits(2), false);
    let held = reserve().expect("first provisionally allocated write");
    let transaction = enter_api_handoff(None);
    let discarded = prepare();
    drop(reserve().expect("preparation must not consume the old quota"));
    transaction.discard();
    let recovery = prepare();
    let (retired, ()) = transaction.commit_with(|| {
        drop(reserve().expect("recovery keeps the previously published capacity"));
    });
    assert!(retired.finish());
    assert!(!*discarded.borrow() && *recovery.borrow());
    let transaction = enter_api_handoff(None);
    let active = prepare();
    let (retired, ()) = transaction.commit_with(|| {
        assert!(matches!(reserve(), Err(AdmissionError::Full)));
        assert!(!*active.borrow());
    });
    assert!(retired.finish());
    assert!(*active.borrow());
    drop(held);
    drop(reserve().expect("room after withdrawal"));
}

#[cfg(test)]
#[path = "rebound_epoch.rs"]
mod rebound_epoch;
