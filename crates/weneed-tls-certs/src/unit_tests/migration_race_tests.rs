// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use a deterministic checkpoint after all handles have been pinned.
use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn a_pinned_set_excludes_external_changes_and_a_second_owner_until_completion() {
    let dir = TestDirectory::new("migration-race");
    let live = registry();
    let store = import(&dir, &live);
    let copy = dir.0.clone();
    let probe = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&probe);
    let concurrent = registry();
    expired(&live);
    expired(&concurrent);
    let operation = move || {
        std::thread::spawn(move || {
            let other = Store::fixture(&copy, "fixture").for_registry(&concurrent);
            assert!(matches!(
                other.reconcile(START, &CancellationToken::new()),
                Err(Fault::Busy)
            ));
            for name in OLD_NAMES {
                let path = copy.join(name);
                let moved = copy.join("user-move");
                let blocked = fs::rename(&path, &moved).expect_err("no rename after verification");
                assert!(
                    matches!(blocked.raw_os_error(), Some(5 | 32 | 33)),
                    "rename: {blocked}"
                );
                let writer = fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .expect_err("no new writer");
                assert!(
                    matches!(writer.raw_os_error(), Some(5 | 32 | 33)),
                    "write: {writer}"
                );
                assert!(!moved.try_exists().expect("no target"));
            }
            observed.store(true, Ordering::Release);
        })
        .join()
        .expect("concurrent storage observer");
    };
    assert!(AT_LEGACY_PIN.replace(Some(Box::new(operation))).is_none());
    store
        .reconcile(START, &CancellationToken::new())
        .expect("cleanup");
    assert!(probe.load(Ordering::Acquire), "race was not exercised");
    check_files(&dir, [false; 3]);
    println!("pinned_set other_owner=busy rename=blocked writer=blocked removed=3");
}

#[test]
fn a_cancelled_maintenance_attempt_keeps_the_original_set_intact() {
    let dir = TestDirectory::new("migration-cancel");
    let live = registry();
    let store = import(&dir, &live);
    expired(&live);
    let deadline = times(&store);
    let cancel = CancellationToken::new();
    let action = cancel.clone();
    assert!(
        AT_LEGACY_PIN
            .replace(Some(Box::new(move || action.cancel())))
            .is_none()
    );
    store
        .reconcile(START, &cancel)
        .expect("stop after verification");
    assert!(cancel.is_cancelled());
    check_files(&dir, [true; 3]);
    assert_eq!(deadline, times(&store));
    store
        .reconcile(START, &CancellationToken::new())
        .expect("next authorized maintenance");
    check_files(&dir, [false; 3]);
}

#[test]
fn the_storage_receipt_must_be_confirmed_before_the_first_disposition() {
    let dir = TestDirectory::new("legacy-before-disposition");
    let live = registry();
    let store = import(&dir, &live);
    let confirmed = times(&store);
    expired(&live);
    let triggered = Store::interrupt_next_index_sync();
    let stop = CancellationToken::new();
    let first = store.reconcile(START, &stop).expect("uncertain receipt");
    triggered();
    assert!(first.active.is_some());
    assert_eq!(times(&store), confirmed);
    check_files(&dir, [true; 3]);
    assert_eq!(journal(&store)["window"]["state"]["removing"], "metadata");
    let second = store
        .reconcile(START, &stop)
        .expect("resume verified removal");
    assert_eq!(second.epoch, first.epoch);
    assert_eq!(times(&store), confirmed);
    check_files(&dir, [false; 3]);
}

#[test]
fn losing_the_current_clock_while_pinning_never_spends_the_remaining_window() {
    let dir = TestDirectory::new("correction-before-cleanup");
    let live = registry();
    let store = import(&dir, &live);
    let anchor = times(&store);
    expired(&live);
    let clock = Arc::clone(&live);
    assert!(
        AT_LEGACY_PIN
            .replace(Some(Box::new(move || set_time(&clock, START + 3600))))
            .is_none()
    );
    let stop = CancellationToken::new();
    store
        .reconcile(START + RETENTION + 3600, &stop)
        .expect("postpone cleanup");
    assert!(AT_LEGACY_PIN.take().is_none());
    assert_eq!(times(&store), anchor);
    check_files(&dir, [true; 3]);
    expired(&live);
    store
        .reconcile(START, &stop)
        .expect("later eligible maintenance");
    check_files(&dir, [false; 3]);
}

#[test]
fn a_matching_object_with_inconsistent_proof_is_never_removed() {
    for edit in ["owner", "time", "digest", "directory"] {
        let dir = TestDirectory::new("legacy-bindings");
        let live = registry();
        let store = import(&dir, &live);
        let path = store.root.join("current");
        let mut manifest: serde_json::Value =
            files::read_record(&path).expect("state").expect("selected");
        let proof = &mut manifest["legacy_migration"];
        match edit {
            "owner" => proof["provider"] = serde_json::json!("another"),
            "time" => proof["window"]["deadline_ms"] = serde_json::json!(1),
            "digest" => proof["originals"]["key"]["digest"] = serde_json::json!("different"),
            "directory" => {
                proof["originals"]["location"]["path_digest"] = serde_json::json!("elsewhere");
            }
            _ => panic!("invalid test input"),
        }
        files::write_record(&path, &manifest).expect("synthetic inconsistency");
        expired(&live);
        let result = store
            .reconcile(START, &CancellationToken::new())
            .expect("managed material remains usable");
        assert!(result.active.is_some());
        check_files(&dir, [true; 3]);
    }
}
