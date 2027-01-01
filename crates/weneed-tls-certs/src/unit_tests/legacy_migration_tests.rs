// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synthetic legacy receipts and host-private time. Never adjust the machine clock.
use super::super::files;
use super::*;
use crate::cert_manager::fixtures::{pending_registry, registry};
use crate::live_reload::LiveReloadRegistry;

#[path = "migration_activation_tests.rs"]
mod activation;
#[cfg(windows)]
#[path = "migration_identity_tests.rs"]
mod identity;
#[cfg(windows)]
#[path = "migration_process_tests.rs"]
mod process;
#[path = "migration_recovery_tests.rs"]
mod recovery;

const START: u64 = 1_893_456_000;
const RETENTION: u64 = 72 * 3600;
const OLD_NAMES: [&str; 3] = ["cert.pem", "cert.key", "cert.meta.json"];

fn set_time(live: &LiveReloadRegistry, second: u64) {
    let clock = live.ntp_clock();
    let local = clock.now_unix_ms() - clock.offset_ms();
    let desired = i64::try_from(second).expect("fixture time") * 1000;
    clock.apply_sample(desired - local, local, 0);
}

fn seed(dir: &TestDirectory) -> Identity {
    let source = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &source, &source.meta);
    source
}

fn check_files(dir: &TestDirectory, present: [bool; 3]) {
    for (name, expected) in OLD_NAMES.into_iter().zip(present) {
        assert_eq!(
            dir.0.join(name).try_exists().expect("inspect original"),
            expected,
            "legacy presence for {name}"
        );
    }
}

fn journal(store: &Store<'_>) -> serde_json::Value {
    let head: serde_json::Value = files::read_record(&store.root.join("current"))
        .expect("read committed selection")
        .expect("selected generation");
    head["legacy_migration"].clone()
}

fn times(store: &Store<'_>) -> (u64, u64) {
    let record = journal(store);
    let window = &record["window"];
    let start = window["verified_ms"]
        .as_u64()
        .expect("durable verified migration time");
    let end = window["deadline_ms"]
        .as_u64()
        .expect("durable removal deadline");
    assert_eq!(end.checked_sub(start), Some(RETENTION * 1000));
    (start, end)
}

#[test]
fn explicit_import_has_a_single_fixed_window_across_schedulers_and_restarts() {
    let dir = TestDirectory::new("migration-deadline");
    let live = registry();
    let initial = seed(&dir);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    set_time(&live, START);
    let result = store.reconcile(START, &stop).expect("authoritative import");
    assert!(
        result
            .active
            .is_some_and(|a| a.key.cert == initial.certified.cert)
    );
    let anchor = times(&store);
    assert!(
        (START * 1000..=u64::try_from(live.ntp_clock().now_unix_ms()).expect("clock"))
            .contains(&anchor.0)
    );
    check_files(&dir, [true; 3]);
    let successor = registry();
    set_time(&successor, START + RETENTION - 3600);
    let restarted = Store::fixture(&dir.0, "fixture").for_registry(&successor);
    let second = restarted
        .reconcile(START + RETENTION - 3600, &stop)
        .expect("restart");
    assert_eq!(result.epoch, second.epoch);
    assert_eq!(anchor, times(&restarted));
    let lease = restarted
        .acquire(START + RETENTION - 3600, &stop)
        .expect("second inspection");
    assert_eq!(lease.snapshot.epoch, result.epoch);
    assert_eq!(anchor, times(&restarted));
    check_files(&dir, [true; 3]);
    println!("migration_window elapsed_seconds=259200 unchanged=true");
}

#[test]
fn a_verified_legacy_bundle_survives_inspection_and_only_eligible_maintenance_may_remove_it() {
    let dir = TestDirectory::new("legacy-readback");
    let initial = seed(&dir);
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    set_time(&live, START);
    assert!(store.inspect(START).expect("read only").is_some());
    assert!(
        !store
            .root
            .try_exists()
            .expect("no migration while preparing")
    );
    let epoch = store.reconcile(START, &stop).expect("migrate").epoch;
    check_files(&dir, [true; 3]);
    let expired = START + RETENTION + 3600;
    set_time(&live, expired);
    let before = contents(&dir.0);
    let view = store.inspect(expired).expect("check selected");
    assert!(view.is_some_and(|x| x.key.cert == initial.certified.cert));
    assert!(contents(&dir.0) == before, "inspection wrote to storage");
    let proposed = pending_registry();
    set_time(&proposed, expired);
    let candidate = Store::fixture(&dir.0, "fixture").for_registry(&proposed);
    assert!(matches!(
        candidate.reconcile(expired, &stop),
        Err(Fault::Cancelled)
    ));
    assert!(
        contents(&dir.0) == before,
        "candidate cleaned the originals"
    );
    live.retire_certificate_publication();
    assert!(matches!(
        store.reconcile(expired, &stop),
        Err(Fault::Cancelled)
    ));
    check_files(&dir, [true; 3]);
    let next = registry();
    set_time(&next, expired);
    let active = Store::fixture(&dir.0, "fixture").for_registry(&next);
    let snapshot = active.reconcile(START, &stop).expect("formal maintenance");
    assert_eq!(epoch, snapshot.epoch);
    assert!(
        snapshot
            .active
            .is_some_and(|a| a.key.cert == initial.certified.cert)
    );
    check_files(&dir, [!cfg!(windows); 3]);
    assert!(active.inspect(expired).expect("managed current").is_some());
    println!(
        "authoritative_cleanup elapsed=true current=true retained={}",
        !cfg!(windows)
    );
}

#[test]
fn missing_proof_or_failed_import_never_grants_deletion_rights() {
    let dir = TestDirectory::new("legacy-incomplete");
    let mut old = renewal_identity("shared.example.test");
    old.meta.ari_cert_id = None;
    legacy_files(&dir.0, &old, &old.meta);
    let live = registry();
    set_time(&live, START);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    assert!(
        store
            .reconcile(START, &stop)
            .expect("unprovable bundle")
            .active
            .is_none()
    );
    let own = renewal_identity("shared.example.test");
    let lease = store.acquire(START, &stop).expect("regular lease");
    lease
        .commit(&own.cert, &own.key, &own.meta, START, &stop)
        .expect("fresh certificate");
    drop(lease);
    set_time(&live, START + RETENTION + 3600);
    store.reconcile(START, &stop).expect("no migration");
    assert!(journal(&store).is_null());
    check_files(&dir, [true; 3]);
    assert!(fs::read(dir.0.join("cert.key")).expect("unowned original") == old.key.as_bytes());
}
