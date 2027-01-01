// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The legacy clock belongs to the completed import, not to a slot or a lease.
use super::*;
use crate::cert_manager::fixtures::warning_log;

fn interrupt_import(store: &Store<'_>, boundary: &'static str) {
    assert_eq!(INTERRUPT.replace(Some(boundary)), None);
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.reconcile(START, &CancellationToken::new())
    }));
    let Err(reason) = interrupted else {
        panic!("missing import interruption at {boundary}")
    };
    assert_eq!(
        reason.downcast_ref::<&str>(),
        Some(&"interrupted publication")
    );
    assert_eq!(INTERRUPT.get(), None);
}

#[test]
fn migration_needs_a_verified_read_back_even_when_selection_is_already_active() {
    let dir = TestDirectory::new("readback-obligation");
    let live = registry();
    let _original = seed(&dir);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    set_time(&live, START);
    interrupt_import(&store, "committed");
    let chosen = store.current().expect("selection").expect("committed");
    assert!(chosen.activated_at.is_some());
    assert!(journal(&store)["window"].is_null());
    let key = store.slot_path(chosen.active.slot, "key");
    let retained = dir.0.join("test-retained-key");
    fs::rename(&key, &retained).expect("temporarily block new generation verification");
    let delayed = START + 10 * 3600;
    set_time(&live, delayed);
    let stop = CancellationToken::new();
    assert!(matches!(
        store.reconcile(delayed, &stop),
        Err(Fault::Damaged)
    ));
    assert!(journal(&store)["window"].is_null());
    check_files(&dir, [true; 3]);
    fs::rename(&retained, &key).expect("restore newly stored material");
    let after = store
        .reconcile(START, &stop)
        .expect("first successful read-back");
    assert_eq!(after.epoch, Some(chosen.active.id));
    let clock = times(&store);
    assert!(clock.0 >= delayed * 1000);
    set_time(&live, START + RETENTION + 3600);
    store
        .reconcile(delayed, &stop)
        .expect("old deadline does not apply");
    check_files(&dir, [true; 3]);
    assert_eq!(times(&store), clock);
    println!("activation_before_readback=true verified_after_delay=true originals=true");
}

#[test]
fn a_migration_uses_a_redacted_warning_before_cleanup_and_does_not_repeat_it() {
    let dir = TestDirectory::new("sensitive-directory-name");
    let live = registry();
    let original = seed(&dir);
    set_time(&live, START);
    let file = dir.0.join("notice.log");
    let logger = warning_log(&file);
    let store = Store::fixture(&dir.0, "fixture")
        .for_registry(&live)
        .with_log(Some(&logger));
    let stop = CancellationToken::new();
    store.reconcile(START, &stop).expect("migrate");
    let (_, end) = times(&store);
    store.reconcile(START, &stop).expect("ordinary maintenance");
    drop(logger);
    let text = fs::read_to_string(&file).expect("recorded notice");
    assert_eq!(text.matches("no longer receive updates").count(), 1);
    assert!(text.contains("configured export paths"));
    let due = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::from_millis(end))
        .expect("fixture deadline");
    assert!(text.contains("2030-01-04T"));
    assert!(text.contains(&weneed_platform_net::log_runtime::format_rfc3339_utc(due)));
    for name in OLD_NAMES {
        assert!(text.contains(name));
    }
    for sensitive in [
        "PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "shared.example.test",
        "sensitive-directory-name",
        "fixture",
    ] {
        assert!(!text.contains(sensitive), "unexpected sensitive value");
    }
    let id = original.meta.ari_cert_id.expect("ARI id");
    assert!(!text.contains(&id));
    check_files(&dir, [true; 3]);
}

#[test]
fn a_lost_notice_cannot_enable_immediate_cleanup_on_a_late_restart() {
    let dir = TestDirectory::new("missing-notice");
    let live = registry();
    seed(&dir);
    set_time(&live, START);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    interrupt_import(&store, "legacy-window");
    let original = times(&store);
    assert_eq!(journal(&store)["window"]["state"], "awaiting_notice");
    let next = registry();
    set_time(&next, START + RETENTION + 3600);
    let owner = Store::fixture(&dir.0, "fixture").for_registry(&next);
    owner
        .reconcile(START, &CancellationToken::new())
        .expect("recover missing notice");
    assert_eq!(times(&owner), original);
    assert_eq!(journal(&owner)["window"]["state"], "preserved");
    check_files(&dir, [true; 3]);
}

#[test]
fn an_independent_standby_rollover_cannot_extend_or_erase_the_original_deadline() {
    let dir = TestDirectory::new("independent-retention");
    let live = registry();
    seed(&dir);
    set_time(&live, START);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    let initial = store.reconcile(START, &stop).expect("legacy publication");
    let deadline = times(&store);
    let oldest = store.current().expect("read").expect("oldest").active.slot;
    for hour in [12, 24] {
        let at = START + hour * 3600;
        set_time(&live, at);
        publish(&store, &renewal_identity("shared.example.test"), at);
        assert_eq!(times(&store), deadline);
        check_files(&dir, [true; 3]);
    }
    assert!(
        !store
            .slot_path(oldest, "key")
            .try_exists()
            .expect("previously retired")
    );
    let current = store.current().expect("selection").expect("successor");
    assert_ne!(Some(current.active.id), initial.epoch);
    let anchor = current.activated_at.expect("activation");
    let before = contents(&dir.0);
    set_time(&live, START + RETENTION + 3600);
    let busy = Guard::storage(&store.root).expect("other writer");
    assert!(matches!(store.reconcile(START, &stop), Err(Fault::Busy)));
    drop(busy);
    assert!(contents(&dir.0) == before, "a non-owner changed storage");
    let selected = store
        .reconcile(START, &stop)
        .expect("only the old import elapsed");
    assert_eq!(selected.epoch, Some(current.active.id));
    assert_eq!(times(&store), deadline);
    check_files(&dir, [!cfg!(windows); 3]);
    let remaining = || {
        contents(&store.root)
            .iter()
            .filter(|(file, _)| file.extension().is_some_and(|x| x == "key"))
            .count()
    };
    assert_eq!(remaining(), 2, "new standby must still exist");
    set_time(&live, anchor + RETENTION + 3600);
    store
        .reconcile(START, &stop)
        .expect("separate later retirement");
    assert_eq!(remaining(), 1);
    assert_eq!(times(&store), deadline);
    println!("ordinary_rotations=2 deadlines_independent=true");
}

#[test]
fn failed_import_damaged_selection_and_other_owners_cannot_remove_sources() {
    let dir = TestDirectory::new("migration-permissions");
    let live = registry();
    seed(&dir);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    set_time(&live, START);
    let stop = CancellationToken::new();
    let interrupted = Store::interrupt_confirmation();
    assert!(matches!(
        store.reconcile(START, &stop),
        Err(Fault::Unconfirmed)
    ));
    interrupted();
    check_files(&dir, [true; 3]);
    assert!(journal(&store)["window"].is_null());
    set_time(&live, START + 3600);
    store.reconcile(START, &stop).expect("authorized recovery");
    let first = times(&store);
    assert!(first.0 >= (START + 3600) * 1000);
    set_time(&live, START + RETENTION + 7200);
    let wrong = Store::fixture(&dir.0, "other").for_registry(&live);
    assert!(matches!(wrong.reconcile(START, &stop), Err(Fault::Foreign)));
    let closed = CancellationToken::new();
    closed.cancel();
    assert!(matches!(
        store.reconcile(START, &closed),
        Err(Fault::Cancelled)
    ));
    assert_eq!(times(&store), first);
    let head = store.root.join("current");
    let saved = fs::read(&head).expect("synthetic receipt");
    fs::write(&head, b"incomplete").expect("inject damaged selection");
    assert!(matches!(store.reconcile(START, &stop), Err(Fault::Damaged)));
    check_files(&dir, [true; 3]);
    fs::write(&head, saved).expect("restore the test selection");
    assert_eq!(times(&store), first);
}

#[test]
fn resuming_from_an_intent_does_not_rebind_the_source_to_a_later_replacement() {
    let dir = TestDirectory::new("interrupted-owner");
    let live = registry();
    let source = seed(&dir);
    set_time(&live, START);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    interrupt_import(&store, "verified");
    let original = dir.0.join("cert.meta.json");
    let before = dir.0.join("external-recovery");
    fs::rename(&original, &before).expect("replace during interruption");
    fs::copy(&before, &original).expect("byte-identical replacement");
    set_time(&live, START + 7200);
    let stop = CancellationToken::new();
    let recovered = store.reconcile(START, &stop).expect("finish the intent");
    assert!(
        recovered
            .active
            .is_some_and(|a| a.key.cert == source.certified.cert)
    );
    assert!(times(&store).0 >= (START + 7200) * 1000);
    set_time(&live, START + RETENTION + 10_800);
    store
        .reconcile(START, &stop)
        .expect("no permission for later replacement");
    check_files(&dir, [true; 3]);
    assert_eq!(journal(&store)["window"]["state"], "preserved");
}

#[test]
fn suppressing_the_advance_notice_does_not_grant_permission_after_the_deadline() {
    use weneed_config_adapter::{NativeLogLevel, NativeLogPlan, NativeRuntimeLogPlan};
    use weneed_platform_net::LogRuntime;
    let dir = TestDirectory::new("migration-log-off");
    let live = registry();
    seed(&dir);
    set_time(&live, START);
    let disabled = LogRuntime::new_prepared(&NativeLogPlan {
        runtime: NativeRuntimeLogPlan {
            level: NativeLogLevel::Off,
            ..NativeRuntimeLogPlan::default()
        },
        ..NativeLogPlan::default()
    });
    disabled.activate().expect("disabled log policy");
    disabled.commit_activated();
    assert!(!disabled.runtime_enabled("certificates", NativeLogLevel::Warn));
    let owner = Store::fixture(&dir.0, "fixture")
        .for_registry(&live)
        .with_log(Some(&disabled));
    let stop = CancellationToken::new();
    owner
        .reconcile(START, &stop)
        .expect("successful import with logs disabled");
    let deadline = times(&owner);
    assert_eq!(journal(&owner)["window"]["state"], "awaiting_notice");
    set_time(&live, START + RETENTION + 3600);
    owner
        .reconcile(START, &stop)
        .expect("still no advance notice");
    check_files(&dir, [true; 3]);
    let log = warning_log(&dir.0.join("later.log"));
    let next = Store::fixture(&dir.0, "fixture")
        .for_registry(&live)
        .with_log(Some(&log));
    next.reconcile(START, &stop)
        .expect("warning too late to remove files");
    assert_eq!(times(&next), deadline);
    assert_eq!(journal(&next)["window"]["state"], "preserved");
    check_files(&dir, [true; 3]);
}

#[cfg(unix)]
#[test]
fn an_open_locked_inode_does_not_protect_the_old_name_from_external_replacement() {
    use std::os::unix::fs::MetadataExt;
    let dir = TestDirectory::new("external-path-substitution");
    let live = registry();
    seed(&dir);
    set_time(&live, START);
    let owner = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    owner.reconcile(START, &stop).expect("verified import");
    let path = dir.0.join("cert.pem");
    let external = dir.0.join("private-copy");
    let original = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("ordinary descriptor");
    original.try_lock().expect("advisory lock");
    fs::rename(&path, &external).expect("old name released");
    fs::copy(&external, &path).expect("same bytes in a different object");
    assert_ne!(
        original.metadata().expect("old identity").ino(),
        path.metadata().expect("new identity").ino()
    );
    let before = contents(&dir.0);
    set_time(&live, START + RETENTION + 3600);
    assert!(
        owner
            .reconcile(START, &stop)
            .expect("managed generation in use")
            .active
            .is_some()
    );
    check_files(&dir, [true; 3]);
    assert!(
        contents(&dir.0) == before,
        "external substitution destroyed data"
    );
    println!("unix_locked_inode rename_allowed=true identical_replacement_preserved=true");
}

#[test]
fn a_mixed_legacy_set_cannot_gain_cleanup_rights_from_a_later_issuance() {
    let dir = TestDirectory::new("mixed-import-source");
    let live = registry();
    set_time(&live, START);
    let old = renewal_identity("shared.example.test");
    let other = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &other, &old.meta);
    let owner = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    assert!(
        owner
            .reconcile(START, &stop)
            .expect("mixed source excluded")
            .active
            .is_none()
    );
    publish(&owner, &other, START);
    assert!(journal(&owner).is_null());
    set_time(&live, START + RETENTION + 3600);
    owner.reconcile(START, &stop).expect("regular owner");
    check_files(&dir, [true; 3]);
    assert!(journal(&owner).is_null());
}
