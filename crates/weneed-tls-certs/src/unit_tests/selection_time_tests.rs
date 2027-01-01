// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only synthetic material and a private NTP clock participate.
use super::*;
use crate::cert_manager::fixtures::short_identity;
use crate::cert_manager::store::DynamicCertSlot;
use crate::live_reload::LiveReloadRegistry;
use weneed_config_adapter::{
    CertKeyType, CloudflareAuthPlan, DomainPatternPlan, NativeCloudflareOriginCaPlan,
    RedactedSecret,
};

#[path = "standby_clock_tests.rs"]
mod standby_time;

fn set_clock(live: &LiveReloadRegistry, second: u64) {
    let clock = live.ntp_clock();
    let local = clock.now_unix_ms() - clock.offset_ms();
    let target = i64::try_from(second).expect("fixture time") * 1000;
    clock.apply_sample(target - local, local, 0);
}

fn cf_plan(dir: &TestDirectory) -> NativeCloudflareOriginCaPlan {
    NativeCloudflareOriginCaPlan {
        domains: vec![DomainPatternPlan::Exact("shared.example.test".into())].into_boxed_slice(),
        auth: CloudflareAuthPlan::ApiToken(RedactedSecret::new("synthetic".into())),
        key_type: CertKeyType::P256,
        validity_days: 7,
        data_dir: dir.0.clone(),
        detour: None,
        detour_index: None,
        domain_resolver: None,
        detour_solely_self_dependent: false,
    }
}

fn origin_leaf(mut leaf: Identity) -> Identity {
    leaf.meta.provider_kind = "cloudflareOriginCa".to_owned();
    leaf.meta.ari_cert_id = None;
    leaf
}

#[test]
fn origin_certificate_that_expires_while_staging_does_not_replace_the_resident() {
    let dir = TestDirectory::new("origin-clock");
    let live = registry();
    let plan = cf_plan(&dir);
    let store = Store::cloudflare(&plan, "fixture").for_registry(&live);
    let old = origin_leaf(identity());
    let candidate = origin_leaf(short_identity());
    let valid = candidate.meta.expires_at_unix - 180;
    set_clock(&live, valid);
    issue(&store, &old, valid).expect("initial origin certificate");
    let previous = current(&store).active.id;
    let moved = live.clone();
    let expired = candidate.meta.expires_at_unix + 120;
    Store::on_verified(move || set_clock(&moved, expired));
    let outcome = issue(&store, &candidate, valid);
    let selected = current(&store);
    assert!(live.ntp_clock().now_unix_secs() >= expired);
    assert!(outcome.is_err(), "an expired origin receipt was published");
    assert_eq!(selected.active.id, previous);
    assert!(store.inspect(expired).expect("read prior").is_some());
}

#[test]
fn confirmation_restart_does_not_consume_the_valid_predecessor() {
    let dir = TestDirectory::new("confirmation-expiry");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let candidate = short_identity();
    let valid = candidate.meta.expires_at_unix - 180;
    set_clock(&live, valid);
    issue(&store, &identity(), valid).expect("older");
    let old = identity();
    issue(&store, &old, valid).expect("resident");
    let previous = current(&store);
    let interrupt = Store::interrupt_confirmation();
    assert!(matches!(
        issue(&store, &candidate, valid),
        Err(Fault::Unconfirmed)
    ));
    interrupt();
    let later = candidate.meta.expires_at_unix + 120;
    set_clock(&live, later);
    let fresh = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let recovered = fresh
        .reconcile(later, &CancellationToken::new())
        .expect("restore prior selection");
    assert_eq!(
        recovered.epoch,
        Some(previous.active.id),
        "an unconfirmed expired selection displaced a usable one"
    );
    assert!(
        recovered
            .active
            .is_some_and(|a| a.key.cert == old.certified.cert)
    );
    let restored = current(&fresh);
    assert_eq!(restored.activated_at, previous.activated_at);
    assert_eq!(
        restored.previous.map(|a| a.id),
        previous.previous.map(|a| a.id)
    );
    assert!(fresh.acquire(later, &CancellationToken::new()).is_ok());
}

#[test]
fn stale_snapshot_cannot_overwrite_a_still_valid_memory_slot() {
    let dir = TestDirectory::new("stale-memory-selection");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let old = identity();
    let candidate = short_identity();
    let valid = candidate.meta.expires_at_unix - 180;
    set_clock(&live, valid);
    let slot = DynamicCertSlot::new("synthetic".into(), false);
    slot.set_certified_key(old.certified, old.meta.clone(), &live);
    issue(&store, &candidate, valid).expect("selected while valid");
    let mut snapshot = store
        .reconcile(valid, &CancellationToken::new())
        .expect("usable read");
    assert!(snapshot.active.is_some());
    set_clock(&live, candidate.meta.expires_at_unix + 120);
    assert_eq!(
        slot.adopt_snapshot(&mut snapshot, &live, &CancellationToken::new()),
        Err(Fault::ValidityChanged),
        "expired receipt crossed the handoff boundary"
    );
    assert_eq!(slot.metadata(), Some(old.meta));
}

#[test]
fn an_expired_unconfirmed_initial_selection_can_be_replaced_by_fresh_material() {
    let dir = TestDirectory::new("initial-selection-expiry");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let leaf = short_identity();
    let now = leaf.meta.expires_at_unix - 180;
    set_clock(&live, now);
    let check = Store::interrupt_confirmation();
    assert!(matches!(issue(&store, &leaf, now), Err(Fault::Unconfirmed)));
    check();
    let later = leaf.meta.expires_at_unix + 120;
    set_clock(&live, later);
    let blank = store
        .reconcile(later, &CancellationToken::new())
        .expect("retire unconfirmed result");
    assert!(blank.active.is_none() && blank.epoch.is_none());
    let next = identity();
    let applied = issue(&store, &next, later).expect("fresh initial generation");
    assert!(
        applied.active.key.cert.iter().eq(&next.certified.cert),
        "wrong initial generation"
    );
}

#[derive(Clone, Copy, Debug)]
enum Completion {
    Publish,
    Cancel,
    Retire,
    Expire,
    OtherOwner,
    Uncertain,
    StillBusy,
}

async fn download_case(action: Completion) {
    use crate::cert_manager::generation::files::Guard;
    let dir = TestDirectory::new("origin-publication-lease");
    let live = registry();
    let plan = cf_plan(&dir);
    let store = Store::cloudflare(&plan, "fixture").for_registry(&live);
    let prior = origin_leaf(identity());
    let downloaded = origin_leaf(short_identity());
    let winner = origin_leaf(identity());
    let now = downloaded.meta.expires_at_unix - 180;
    set_clock(&live, now);
    issue(&store, &prior, now).expect("first receipt");
    let before = current(&store).active.id;
    let stop = CancellationToken::new();
    let lease = store.acquire(now, &stop).expect("active issuance");
    let mut reader = Guard::inspect(&store.root).expect("normal read");
    assert!(reader.is_some());
    let signal = Store::observe_contention();
    let result = {
        let commit = lease.commit_download(
            &downloaded.cert,
            &downloaded.key,
            &downloaded.meta,
            now,
            &stop,
        );
        tokio::pin!(commit);
        tokio::select! {
            biased;
            result=&mut commit=>panic!("completed before observation: {:?}",result.err()),
            ()=signal.cancelled()=>{}
        }
        assert!(matches!(Guard::issue(&store.root), Err(Fault::Busy)));
        if !matches!(action, Completion::StillBusy) {
            drop(reader.take());
        }
        let confirm = matches!(action, Completion::Uncertain).then(Store::interrupt_confirmation);
        match action {
            Completion::Cancel => stop.cancel(),
            Completion::Retire => live.retire_certificate_publication(),
            Completion::Expire => set_clock(&live, downloaded.meta.expires_at_unix + 120),
            Completion::OtherOwner => store
                .publish_peer(&winner.cert, &winner.key, &winner.meta)
                .expect("peer"),
            _ => {}
        }
        let result = commit.await;
        if let Some(verify) = confirm {
            verify();
        }
        result
    };
    drop(reader);
    drop(lease);
    assert!(Guard::issue(&store.root).is_ok());
    match action {
        Completion::Publish => {
            let success = result.expect("retained download");
            assert!(!success.adopted && success.active.key.cert == downloaded.certified.cert);
        }
        Completion::OtherOwner => {
            let success = result.expect("adopt the other commit");
            assert!(success.adopted && success.active.key.cert == winner.certified.cert);
        }
        Completion::Uncertain => {
            assert!(matches!(result, Err(Fault::Unconfirmed)));
            assert!(matches!(store.inspect(now), Err(Fault::Unconfirmed)));
            let selected = current(&store).active.id;
            let confirmed = store.reconcile(now, &stop).expect("local confirmation");
            assert_eq!(confirmed.epoch, Some(selected));
            assert!(
                confirmed
                    .active
                    .is_some_and(|a| a.key.cert == downloaded.certified.cert)
            );
        }
        Completion::Cancel | Completion::Retire | Completion::Expire | Completion::StillBusy => {
            let expected = match action {
                Completion::Expire => Fault::ValidityChanged,
                Completion::StillBusy => Fault::Busy,
                _ => Fault::Cancelled,
            };
            assert_eq!(result.err(), Some(expected));
            assert_eq!(current(&store).active.id, before);
        }
    }
}

#[tokio::test]
async fn download_recovery_preserves_issuer_epoch_and_cancellation() {
    for action in [
        Completion::Publish,
        Completion::Cancel,
        Completion::Retire,
        Completion::Expire,
        Completion::OtherOwner,
        Completion::Uncertain,
        Completion::StillBusy,
    ] {
        tokio::time::timeout(
            std::time::Duration::from_secs(45),
            Box::pin(download_case(action)),
        )
        .await
        .unwrap_or_else(|_| panic!("download never resolved: {action:?}"));
    }
}

#[test]
fn revoked_or_cancelled_handoff_does_not_install_verified_material() {
    for retire in [false, true] {
        let live = registry();
        let slot = DynamicCertSlot::new("test-owner".into(), false);
        let old = identity();
        slot.set_certified_key(old.certified, old.meta.clone(), &live);
        let next = identity();
        let active = Active {
            key: next.certified,
            meta: next.meta,
        };
        let stop = CancellationToken::new();
        if retire {
            live.retire_certificate_publication();
        } else {
            stop.cancel();
        }
        assert_eq!(slot.publish(active, &live, &stop), Err(Fault::Cancelled));
        assert_eq!(slot.metadata(), Some(old.meta));
    }
}

#[test]
fn an_adjusted_clock_must_not_retire_the_standby_at_the_moment_of_activation() {
    let dir = TestDirectory::new("clock-at-retirement");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let initial = 1_893_456_000;
    set_clock(&live, initial);
    issue(&store, &identity(), initial).expect("resident before correction");
    let prior = current(&store).active;
    let preparation = initial + 5 * 86_400;
    set_clock(&live, preparation);
    let corrected = initial + 3600;
    let isolated = live.clone();
    Store::on_verified(move || set_clock(&isolated, corrected));
    issue(&store, &identity(), preparation).expect("selection after time correction");
    let head = current(&store);
    let effective = head.activated_at.expect("confirmed activation");
    assert!((corrected..=live.ntp_clock().now_unix_secs()).contains(&effective));
    let present = store.slot_path(prior.slot, "key").is_file();
    println!(
        "clock_correction prior_valid=true activation_confirmed=true standby_retained={present}"
    );
    assert!(
        present,
        "an earlier preparation sample consumed the new standby window"
    );
    assert_eq!(head.previous.as_ref().map(|entry| entry.id), Some(prior.id));
    let restarted = Store::fixture(&dir.0, "fixture");
    let stop = CancellationToken::new();
    restarted
        .reconcile(effective + RETENTION_SECS - 1, &stop)
        .expect("still eligible");
    assert_eq!(
        current(&restarted).previous.as_ref().map(|entry| entry.id),
        Some(prior.id)
    );
    restarted
        .reconcile(effective + RETENTION_SECS, &stop)
        .expect("end of eligibility");
    assert!(current(&restarted).previous.is_none());
}
