// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Handle identity, external ownership and concurrent readers on the local test volume.
use super::*;
use std::os::windows::fs::OpenOptionsExt;

fn expired(live: &LiveReloadRegistry) {
    set_time(live, START + RETENTION + 3600);
}

fn import<'a>(dir: &'a TestDirectory, live: &'a LiveReloadRegistry) -> Store<'a> {
    set_time(live, START);
    seed(dir);
    let store = Store::fixture(&dir.0, "fixture").for_registry(live);
    store
        .reconcile(START, &CancellationToken::new())
        .expect("migrate");
    assert_eq!(journal(&store)["window"]["state"], "scheduled");
    store
}

fn preserve(store: &Store<'_>, dir: &TestDirectory) {
    let projected = store
        .reconcile(START, &CancellationToken::new())
        .expect("serve managed certificate");
    assert!(projected.active.is_some());
    assert_eq!(journal(store)["window"]["state"], "preserved");
    check_files(dir, [true; 3]);
}

#[test]
fn a_same_name_replacement_with_identical_bytes_is_an_external_file() {
    for name in OLD_NAMES {
        let dir = TestDirectory::new("legacy-replaced");
        let live = registry();
        let store = import(&dir, &live);
        let target = dir.0.join(name);
        let prior = dir.0.join("moved-original");
        fs::rename(&target, &prior).expect("move old file");
        fs::copy(&prior, &target).expect("byte-identical external replacement");
        expired(&live);
        preserve(&store, &dir);
        assert!(
            fs::read(&target).expect("external material")
                == fs::read(&prior).expect("unmoved bytes")
        );
        // Resolving a conflict by reusing an old path is not fresh authority.
        fs::remove_file(&target).expect("retire synthetic replacement");
        fs::rename(&prior, &target).expect("restore fixture");
        preserve(&store, &dir);
        println!("external_replacement role={name} identical=true preserved=true");
    }
}

#[test]
fn external_edits_and_link_aliases_block_the_whole_cleanup() {
    for edit in [true, false] {
        for name in OLD_NAMES {
            let dir = TestDirectory::new("legacy-edit-conflict");
            let live = registry();
            let store = import(&dir, &live);
            let target = dir.0.join(name);
            let export = dir.0.join("external-export");
            if edit {
                let length = usize::try_from(fs::metadata(&target).expect("test file").len())
                    .expect("small test size");
                fs::write(&target, vec![b'x'; length]).expect("in-place same length edit");
            } else {
                fs::hard_link(&target, &export).expect("external link sharing the old file");
            }
            let before = contents(&dir.0);
            expired(&live);
            preserve(&store, &dir);
            let after = contents(&dir.0);
            for (path, digest) in before {
                if path.parent() == Some(dir.0.as_path()) {
                    assert!(
                        after.iter().any(|(p, h)| *p == path && *h == digest),
                        "external file changed"
                    );
                }
            }
        }
    }
}

#[test]
fn links_or_ownership_uncertainty_during_import_cannot_later_gain_cleanup_rights() {
    let dir = TestDirectory::new("linked-legacy-key");
    let live = registry();
    let source = seed(&dir);
    let alias = dir.0.join("export-recovery");
    fs::hard_link(dir.0.join("cert.key"), &alias).expect("external recovery link");
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    set_time(&live, START);
    assert!(
        store
            .reconcile(START, &stop)
            .expect("key still usable")
            .active
            .is_some_and(|x| x.key.cert == source.certified.cert)
    );
    let original = times(&store);
    assert_eq!(journal(&store)["window"]["state"], "preserved");
    fs::remove_file(alias).expect("unlink the extra fixture name");
    expired(&live);
    preserve(&store, &dir);
    assert_eq!(times(&store), original);
}

#[test]
fn an_ordinary_reader_postpones_every_removal_without_changing_the_deadline() {
    for name in OLD_NAMES {
        let dir = TestDirectory::new("legacy-reader");
        let live = registry();
        let store = import(&dir, &live);
        let before = times(&store);
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(dir.0.join(name))
            .expect("pin without delete sharing");
        expired(&live);
        let stop = CancellationToken::new();
        assert!(
            store
                .reconcile(START, &stop)
                .expect("busy cleanup")
                .active
                .is_some()
        );
        check_files(&dir, [true; 3]);
        assert_eq!(times(&store), before);
        assert_eq!(journal(&store)["window"]["state"], "scheduled");
        drop(reader);
        store
            .reconcile(START, &stop)
            .expect("cleanup after release");
        assert_eq!(times(&store), before);
        assert_eq!(journal(&store)["window"]["state"], "removed");
        check_files(&dir, [false; 3]);
    }
}

#[test]
fn independent_exports_recovery_material_and_recreated_paths_do_not_belong_to_this_import() {
    let dir = TestDirectory::new("unrelated-export");
    let live = registry();
    let store = import(&dir, &live);
    let retained = dir.0.join("export");
    fs::create_dir(&retained).expect("external target");
    for name in OLD_NAMES {
        fs::copy(dir.0.join(name), retained.join(name)).expect("independent copy");
    }
    let recovery = retained.join("old-recovery");
    fs::copy(retained.join("cert.key"), &recovery).expect("recovery object");
    let original = contents(&retained);
    expired(&live);
    let stop = CancellationToken::new();
    store
        .reconcile(START, &stop)
        .expect("cleanup eligible originals");
    check_files(&dir, [false; 3]);
    assert!(
        contents(&retained) == original,
        "independent export changed"
    );
    for name in OLD_NAMES {
        fs::copy(retained.join(name), dir.0.join(name))
            .expect("third-party replacement after completion");
    }
    let restored = contents(&dir.0);
    store.reconcile(START, &stop).expect("completed receipt");
    assert!(contents(&dir.0) == restored, "completed cleanup repeated");
}

#[test]
fn the_original_directory_must_not_be_substituted_alongside_a_copied_receipt() {
    let original = TestDirectory::new("original-provider");
    let other = TestDirectory::new("substitute-provider");
    let live = registry();
    let store = import(&original, &live);
    // Keep both object sets on the same volume, including the managed directory.
    for name in OLD_NAMES {
        fs::rename(original.0.join(name), other.0.join(name)).expect("move fixture");
    }
    let substitute = Store::fixture(&other.0, "fixture").for_registry(&live);
    fs::rename(&store.root, &substitute.root).expect("carry the managed generation");
    expired(&live);
    preserve(&substitute, &other);
    assert!(
        substitute
            .inspect(START)
            .expect("fresh independent current")
            .is_some()
    );
}

#[test]
fn a_missing_original_or_directory_in_its_place_is_preserved_as_a_conflict() {
    for occupied in [true, false] {
        let dir = TestDirectory::new("legacy-missing");
        let live = registry();
        let store = import(&dir, &live);
        let target = dir.0.join("cert.key");
        fs::rename(&target, dir.0.join("user-backup")).expect("user moved key");
        if occupied {
            fs::create_dir(&target).expect("unrelated directory");
        }
        expired(&live);
        let snapshot = store
            .reconcile(START, &CancellationToken::new())
            .expect("new cache usable");
        assert!(snapshot.active.is_some());
        assert_eq!(journal(&store)["window"]["state"], "preserved");
        assert_eq!(target.is_dir(), occupied);
        assert!(dir.0.join("user-backup").is_file());
        assert!(dir.0.join("cert.pem").is_file());
        assert!(dir.0.join("cert.meta.json").is_file());
    }
}

#[path = "migration_race_tests.rs"]
mod race;

#[test]
fn read_only_members_are_detected_before_removing_any_of_the_triplet() {
    for early in [false, true] {
        let dir = TestDirectory::new("legacy-read-only");
        let live = registry();
        let key = dir.0.join("cert.key");
        let owner = Store::fixture(&dir.0, "fixture").for_registry(&live);
        set_time(&live, START);
        seed(&dir);
        let stop = CancellationToken::new();
        let original = fs::metadata(&key).expect("legacy key").permissions();
        let mut protected = original.clone();
        protected.set_readonly(true);
        if early {
            fs::set_permissions(&key, protected.clone()).expect("protect before import");
        }
        let result = owner.reconcile(START, &stop).expect("admit verified bytes");
        assert!(result.active.is_some());
        if !early {
            fs::set_permissions(&key, protected).expect("protect after import");
        }
        expired(&live);
        let snapshot = owner
            .reconcile(START, &stop)
            .expect("maintenance without permission changes");
        assert!(snapshot.active.is_some());
        assert!(
            fs::metadata(&key)
                .expect("preserved key")
                .permissions()
                .readonly()
        );
        fs::set_permissions(&key, original).expect("restore fixture permissions");
        assert_eq!(journal(&owner)["window"]["state"], "preserved");
        check_files(&dir, [true; 3]);
    }
}

#[test]
fn inconsistent_directory_and_journal_prefixes_keep_the_other_files() {
    // Model a stale directory entry or an older durable selection. No real
    // power loss or drive cache policy is assumed by this fixture.
    for journal_ahead in [false, true] {
        let dir = TestDirectory::new("legacy-write-ordering");
        let live = registry();
        let store = import(&dir, &live);
        let head = store.root.join("current");
        let mut saved: serde_json::Value =
            files::read_record(&head).expect("read").expect("migration");
        let epoch = store.current().expect("head").expect("selected").active.id;
        if journal_ahead {
            saved["legacy_migration"]["window"]["state"] = serde_json::json!({"removing":"key"});
        } else {
            fs::remove_file(dir.0.join("cert.meta.json")).expect("only the first removal survived");
        }
        files::write_record(&head, &saved).expect("model the durable index");
        expired(&live);
        let snapshot = store
            .reconcile(START, &CancellationToken::new())
            .expect("retain working generation");
        assert_eq!(snapshot.epoch, Some(epoch));
        assert!(snapshot.active.is_some());
        assert_eq!(journal(&store)["window"]["state"], "preserved");
        check_files(&dir, [true, true, journal_ahead]);
        println!("storage_order journal_ahead={journal_ahead} remaining_originals_preserved=true");
    }
}

#[test]
fn a_metadata_rewrite_with_equivalent_json_is_still_an_external_change() {
    let dir = TestDirectory::new("legacy-reformatted");
    let live = registry();
    let store = import(&dir, &live);
    let path = dir.0.join("cert.meta.json");
    let mut bytes = fs::read(&path).expect("old JSON");
    bytes.extend_from_slice(b"\r\n");
    fs::write(&path, &bytes).expect("external formatting");
    expired(&live);
    preserve(&store, &dir);
    assert!(
        fs::read(path).expect("retained external metadata") == bytes,
        "rewritten metadata lost"
    );
}
