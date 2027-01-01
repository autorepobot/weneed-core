// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The preparation sample is deliberately different from the effective clock.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Route {
    Ready,
    Intent,
    Renamed,
}

fn interrupted_intent(store: &Store<'_>, leaf: &Identity, now: u64) {
    const REASON: &str = "interrupt just before selection";
    Store::on_verified(|| std::panic::resume_unwind(Box::new(REASON)));
    let interrupted =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| issue(store, leaf, now)));
    let Err(payload) = interrupted else {
        panic!("missing intent interruption")
    };
    assert_eq!(payload.downcast_ref::<&str>(), Some(&REASON));
    assert!(store.root.join(PENDING).is_file());
}

fn timer_case(route: Route, effective_valid: bool) {
    let dir = TestDirectory::new("effective-eligibility");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let previous = short_identity();
    let expiry = previous.meta.expires_at_unix;
    let start = expiry - 7_200;
    set_clock(&live, start);
    issue(&store, &previous, start).expect("confirmed prior generation");
    let initial = current(&store).active;
    let prior_key = store.slot_path(initial.slot, "key");
    let new = identity();
    let (preparing, effective) = if effective_valid {
        (expiry + 7200, expiry - 1800)
    } else {
        (expiry - 1800, expiry + 7200)
    };
    set_clock(&live, preparing);
    let stop = CancellationToken::new();
    match route {
        Route::Ready => {
            let clock = live.clone();
            Store::on_verified(move || set_clock(&clock, effective));
            issue(&store, &new, preparing).expect("complete selection");
        }
        Route::Intent => {
            interrupted_intent(&store, &new, preparing);
            assert_eq!(current(&store).active.id, initial.id);
        }
        Route::Renamed => {
            let reached = Store::interrupt_confirmation();
            assert!(matches!(
                issue(&store, &new, preparing),
                Err(Fault::Unconfirmed)
            ));
            reached();
            assert!(current(&store).activated_at.is_none());
        }
    }
    if !matches!(route, Route::Ready) {
        set_clock(&live, effective);
        let snapshot = store
            .reconcile(preparing, &stop)
            .expect("recover a pending selection");
        assert!(
            snapshot
                .active
                .is_some_and(|leaf| leaf.key.cert == new.certified.cert)
        );
    }
    let selected = current(&store);
    let activated = selected.activated_at.expect("activation time");
    assert!((effective..=live.ntp_clock().now_unix_secs()).contains(&activated));
    let retained = selected
        .previous
        .as_ref()
        .is_some_and(|p| p.id == initial.id);
    println!(
        "eligibility route={route:?} valid_at_activation={effective_valid} retained={retained}"
    );
    assert_eq!(
        retained, effective_valid,
        "the effective clock decides standby eligibility"
    );
    assert_eq!(prior_key.try_exists().expect("prior slot"), effective_valid);
    set_clock(&live, expiry + 7200);
    store
        .reconcile(expiry + 7200, &stop)
        .expect("definite expiry");
    assert!(current(&store).previous.is_none());
    assert!(!prior_key.try_exists().expect("retired material"));
    set_clock(&live, expiry - 1200);
    store
        .reconcile(expiry - 1200, &stop)
        .expect("later correction");
    let after = current(&store);
    assert!(
        after.previous.is_none(),
        "a retired generation regained eligibility"
    );
    assert_eq!(after.active.id, selected.active.id);
    assert!(
        store
            .inspect(expiry - 1200)
            .expect("current")
            .is_some_and(|leaf| leaf.key.cert == new.certified.cert)
    );
}

#[test]
fn direct_publication_preserves_a_predecessor_still_valid_at_activation() {
    timer_case(Route::Ready, true);
}

#[test]
fn restored_intent_uses_the_time_of_confirmation() {
    timer_case(Route::Intent, true);
}

#[test]
fn interrupted_confirmation_retains_the_predecessor_until_evaluated() {
    timer_case(Route::Renamed, true);
}

#[test]
fn expired_material_stays_ineligible_after_a_later_correction() {
    for route in [Route::Ready, Route::Intent, Route::Renamed] {
        timer_case(route, false);
    }
}

#[test]
fn cancel_unconfirmed_keeps_the_original_deadline_without_restoring_an_expired_slot() {
    let dir = TestDirectory::new("cancel-eligibility");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let short = short_identity();
    let expiry = short.meta.expires_at_unix;
    let activation = expiry - 73 * 3600;
    set_clock(&live, activation - 3600);
    issue(&store, &identity(), activation - 3600).expect("initial");
    let oldest = current(&store).active.slot;
    set_clock(&live, activation);
    issue(&store, &identity(), activation).expect("prior");
    let original = current(&store);
    let staged_at = expiry - 7200;
    set_clock(&live, staged_at);
    let reached = Store::interrupt_confirmation();
    assert!(matches!(
        issue(&store, &short, staged_at),
        Err(Fault::Unconfirmed)
    ));
    reached();
    let expired = expiry + 3600;
    set_clock(&live, expired);
    let stop = CancellationToken::new();
    let restored = store
        .reconcile(staged_at, &stop)
        .expect("cancel invalid transaction");
    assert_eq!(restored.epoch, Some(original.active.id));
    let head = current(&store);
    assert_eq!(head.activated_at, original.activated_at);
    assert!(head.previous.is_none());
    assert!(
        !store
            .slot_path(oldest, "key")
            .try_exists()
            .expect("no expired standby")
    );
    set_clock(&live, staged_at);
    store
        .reconcile(staged_at, &stop)
        .expect("inspect after clock change");
    assert!(current(&store).previous.is_none());
}

#[test]
fn a_retired_owner_cannot_resume_an_interrupted_receipt() {
    let dir = TestDirectory::new("retired-confirmation");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let now = live.ntp_clock().now_unix_secs();
    issue(&store, &identity(), now).expect("first");
    let hit = Store::interrupt_confirmation();
    assert!(matches!(
        issue(&store, &identity(), now),
        Err(Fault::Unconfirmed)
    ));
    hit();
    let before = current(&store);
    live.retire_certificate_publication();
    assert!(matches!(
        store.reconcile(now, &CancellationToken::new()),
        Err(Fault::Cancelled)
    ));
    let after = current(&store);
    assert_eq!(before.active.id, after.active.id);
    assert!(after.activated_at.is_none());
}

#[test]
fn a_second_lease_after_recovery_does_not_reuse_the_old_clock_sample() {
    let dir = TestDirectory::new("lease-after-correction");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let start = 1_893_456_000;
    set_clock(&live, start);
    issue(&store, &identity(), start).expect("initial generation");
    let prior = current(&store).active;
    let sample = start + 5 * 86_400;
    set_clock(&live, sample);
    interrupted_intent(&store, &identity(), sample);
    set_clock(&live, start + 3600);
    let stop = CancellationToken::new();
    let selected = store
        .reconcile(sample, &stop)
        .expect("recovered publication");
    assert_eq!(
        current(&store).previous.as_ref().map(|p| p.id),
        Some(prior.id)
    );
    // The provider can acquire a lease in the same cycle. No pending
    // publication remains to trigger another confirmation.
    let lease = store.acquire(sample, &stop).expect("second inspection");
    assert_eq!(lease.snapshot.epoch, selected.epoch);
    let retained = current(&store)
        .previous
        .as_ref()
        .is_some_and(|p| p.id == prior.id);
    println!("steady_maintenance lease=true within_window=true retained={retained}");
    assert!(
        retained,
        "a stale sample consumed the standby window after confirmation"
    );
    assert!(
        store
            .slot_path(prior.slot, "key")
            .try_exists()
            .expect("standby key")
    );
}

#[test]
fn maintenance_of_a_confirmed_receipt_observes_the_actual_end_of_retention() {
    let dir = TestDirectory::new("retention-after-correction");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let sample = 1_893_456_000;
    set_clock(&live, sample);
    issue(&store, &identity(), sample).expect("first generation");
    let prior = current(&store).active;
    issue(&store, &identity(), sample).expect("second generation");
    let head = current(&store);
    let activated = head.activated_at.expect("activation time");
    assert_eq!(head.previous.as_ref().map(|p| p.id), Some(prior.id));
    set_clock(&live, activated + RETENTION_SECS + 3600);
    let stop = CancellationToken::new();
    let status = store
        .reconcile(sample, &stop)
        .expect("check after deadline");
    assert_eq!(status.epoch, Some(head.active.id));
    let retained = current(&store).previous.is_some();
    println!("steady_maintenance lease=false within_window=false retained={retained}");
    assert!(!retained, "maintenance reused the pre-deadline sample");
    assert!(
        !store
            .slot_path(prior.slot, "key")
            .try_exists()
            .expect("expired standby key")
    );
    set_clock(&live, sample);
    store
        .reconcile(sample, &stop)
        .expect("later clock correction");
    assert!(current(&store).previous.is_none());
}
