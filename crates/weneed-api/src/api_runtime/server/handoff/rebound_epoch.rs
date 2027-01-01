// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compare fresh rebinding to reuse with the same host and the same rotation.
//! No certificate is loaded. Only the lifecycle registry and generation counters run.

use super::{
    ApiHandoffSet, ApiPhysicalListener, EventDelivery, Replacement, changed_listeners, enter,
    stage_candidate, test_state,
};
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::NativeTrustPlan;
use weneed_tls_certs::live_reload::LiveReloadRegistry;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rotation {
    None,
    Prepared,
    Staged,
    Publishing,
    Published,
    Discarded,
}

fn check_epoch(rebind: bool, rotation: Rotation) {
    let mut previous = (*test_state(true, None, &[])).clone();
    let bus = Arc::clone(&previous.bridge.event_bus);
    let old_registry =
        LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("local registry");
    old_registry.set_event_bus(Arc::clone(&bus));
    old_registry.activate_certificate_publication();
    previous.server_client_auth_gen_handle = Some(old_registry.server_client_auth_gen_handle());
    previous.client_auth.configured = true;
    previous.auth_fingerprint.client_auth = previous.client_auth;
    let previous = Arc::new(previous);
    let old = ApiPhysicalListener::in_memory(Arc::clone(&previous));
    assert_eq!(bus.publish("before", "{}".into()), 1);
    let guard = enter(&old);
    let pending = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("next registry");
    pending.set_event_bus(Arc::clone(&bus));
    let mut state = (*previous).clone();
    state.server_client_auth_gen_handle = Some(pending.server_client_auth_gen_handle());
    let (bindings, swaps) = if rebind {
        old.accept_released();
        let (retired, confirmed) = guard.release_for_rebind(Duration::ZERO);
        assert!(confirmed && retired.finish());
        state.renew_revocation();
        let fresh = ApiPhysicalListener::in_memory(Arc::new(state));
        (
            ApiHandoffSet {
                listeners: vec![fresh],
            },
            Vec::new(),
        )
    } else {
        assert!(old.try_retain());
        let swap = Replacement {
            physical: Arc::clone(&old),
            next: Arc::new(state),
            previous: Arc::clone(&previous),
            auth_changed: false,
            #[cfg(unix)]
            acl_change: None,
        };
        (
            ApiHandoffSet {
                listeners: vec![Arc::clone(&old)],
            },
            vec![swap],
        )
    };
    if rotation == Rotation::Prepared {
        assert_eq!(pending.advance_server_client_auth_gen(), 2);
    }
    let initially_changed = changed_listeners(&bindings);
    let activation = stage_candidate(&previous, &bindings, swaps);
    if matches!(rotation, Rotation::Staged | Rotation::Discarded) {
        assert_eq!(pending.advance_server_client_auth_gen(), 2);
    }
    assert_eq!(
        bus.replay_position(),
        (1, 1),
        "no uncommitted history changes"
    );
    let changed_before_commit = changed_listeners(&bindings);
    if rotation == Rotation::Discarded {
        guard.discard();
        drop(guard);
        pending.retire_certificate_publication();
        assert!(!*activation.borrow());
    } else {
        old_registry.handoff_certificate_publication(&pending);
        if rotation == Rotation::Publishing {
            let (retiring, ()) = guard.commit_with(|| {
                assert!(!*activation.borrow());
                assert_eq!(pending.advance_server_client_auth_gen(), 2);
                assert_eq!(bus.replay_position(), (1, 1));
                pending.activate_certificate_publication();
            });
            assert!(retiring.finish());
        } else {
            pending.activate_certificate_publication();
            assert!(guard.commit().finish());
        }
        assert!(*activation.borrow());
        if rotation == Rotation::Published {
            assert_eq!(pending.advance_server_client_auth_gen(), 2);
        }
    }
    check_replay(
        &bus,
        &bindings,
        rebind,
        rotation,
        initially_changed,
        changed_before_commit,
    );
    assert!(bindings.finish());
}

fn check_replay(
    bus: &Arc<weneed_platform_net::EventBus>,
    bindings: &ApiHandoffSet,
    rebind: bool,
    rotation: Rotation,
    initially_changed: bool,
    changed_before_commit: bool,
) {
    assert_eq!(bindings.listeners.len(), 1);
    let first = bus.subscribe(Some((Some(bus.boot_id()), 0))).try_next();
    let gap = matches!(
        first,
        Some(EventDelivery::Gap {
            reason: "authChanged",
            dropped_count: 1,
            from_seq: 1,
            next_seq: 2,
        })
    );
    let prior = matches!(first, Some(EventDelivery::Event(record)) if record.seq == 1);
    let position = bus.replay_position();
    println!(
        "EPOCH rebind={rebind} rotation={rotation:?} staged={initially_changed} rechecked={changed_before_commit} current={} floor={} gap={gap} old={prior}",
        position.0, position.1
    );
    if matches!(rotation, Rotation::None | Rotation::Discarded) {
        assert_eq!(position, (1, 1));
        assert!(prior && !gap, "an unchanged host must retain replay");
    } else {
        assert_eq!(position, (1, 2));
        assert!(
            gap && !prior,
            "published authority must fence the original replay"
        );
    }
}

#[test]
fn unchanged_rebinding_and_discarded_rotations_keep_history() {
    for rebind in [false, true] {
        check_epoch(rebind, Rotation::None);
        check_epoch(rebind, Rotation::Discarded);
    }
}

#[test]
fn a_rotation_before_rebinding_or_after_publication_is_detected() {
    check_epoch(true, Rotation::Prepared);
    check_epoch(true, Rotation::Published);
}

#[test]
fn reused_listener_rechecks_the_staged_generation() {
    check_epoch(false, Rotation::Staged);
}

#[test]
fn rebound_listener_rechecks_the_staged_generation() {
    check_epoch(true, Rotation::Staged);
}

#[test]
fn publishing_rechecks_after_the_host_callback() {
    check_epoch(false, Rotation::Publishing);
    check_epoch(true, Rotation::Publishing);
}

#[test]
fn discarding_a_changed_rebind_keeps_the_original_history_for_recovery() {
    let state = test_state(true, None, &[]);
    let bus = &state.bridge.event_bus;
    let old = ApiPhysicalListener::in_memory(Arc::clone(&state));
    let guard = enter(&old);
    assert_eq!(bus.publish("before", "{}".into()), 1);
    let mut reconnect = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    old.accept_released();
    let (retiring, released) = guard.release_for_rebind(Duration::ZERO);
    assert!(released && retiring.finish());
    let mut staged = (*state).clone();
    staged.renew_revocation();
    staged.auth_fingerprint.client_trust_digest = Some([8; 32]);
    let changed = ApiHandoffSet {
        listeners: vec![ApiPhysicalListener::in_memory(Arc::new(staged))],
    };
    let observer = Arc::downgrade(&changed.listeners[0]);
    let abandoned = stage_candidate(&state, &changed, Vec::new());
    assert!(changed.finish());
    assert!(
        observer.upgrade().is_none(),
        "a stage must not retain the physical owner"
    );
    guard.discard();
    assert!(!*abandoned.borrow());
    assert_eq!(bus.replay_position(), (1, 1));

    let mut restored = (*state).clone();
    restored.renew_revocation();
    let recovery = ApiHandoffSet {
        listeners: vec![ApiPhysicalListener::in_memory(Arc::new(restored))],
    };
    let activation = stage_candidate(&state, &recovery, Vec::new());
    assert!(guard.commit().finish());
    assert!(*activation.borrow());
    assert_eq!(bus.replay_position(), (1, 1));
    assert!(matches!(reconnect.try_next(), Some(EventDelivery::Event(r)) if r.seq == 1));
    assert_eq!(reconnect.try_next(), None);
    assert!(recovery.finish());
}
