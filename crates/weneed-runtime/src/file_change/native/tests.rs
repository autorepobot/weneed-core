// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real subscriptions plus deterministic backend-error and callback-order tests.

use std::fs;
use std::sync::Arc;

use notify::event::{AccessKind, AccessMode, ModifyKind};
use notify::{Event, EventKind};

use super::{Check, Duration, Hint, Instant, Interests, Monitor, Route, Session, inbox::Inbox};
use crate::rule_set_runtime_tests::TempDirGuard;

#[test]
fn narrow_filters_ignore_unrelated_siblings_and_read_feedback() {
    let dir = TempDirGuard::new("interests");
    let parent = dir.path().join("only").join("rules");
    fs::create_dir_all(&parent).expect("fixture directories");
    let file = parent.join("target");
    fs::write(&file, b"start").expect("watch target");
    let route = Route::resolve(&file).expect("ordinary source");
    let mut filters = Interests::default();
    filters.add(0, &route, false);
    filters.add(1, &route, false);
    let canonical = parent.canonicalize().expect("parent path");
    assert!(filters.registrations().contains_key(&canonical));
    // The filesystem root and the unrelated ordinary ancestor are not watched.
    assert!(
        !filters
            .registrations()
            .contains_key(canonical.parent().expect("ancestor"))
    );
    assert!(
        filters
            .registrations()
            .keys()
            .all(|path| path.parent().is_some())
    );
    let inbox = Inbox::default();
    inbox.record(
        &filters,
        &Event::new(EventKind::Modify(ModifyKind::Any)).add_path(canonical.join("other")),
    );
    inbox.record(
        &filters,
        &Event::new(EventKind::Access(AccessKind::Close(AccessMode::Read)))
            .add_path(canonical.join("target")),
    );
    assert!(inbox.close().is_empty());
    let inbox = Inbox::default();
    let event = Event::new(EventKind::Modify(ModifyKind::Any)).add_path(canonical.join("target"));
    inbox.record(&filters, &event);
    let result = inbox.close();
    assert_eq!(result.get(&0), Some(&Hint::Content));
    assert_eq!(result.get(&1), Some(&Hint::Content));
    inbox.record(&filters, &event);
    inbox.fail();
    assert!(inbox.close().is_empty(), "late callback after closure");
}

#[test]
fn partial_directory_registration_reports_only_affected_paths() {
    let base = TempDirGuard::new("registration");
    let normal = base.path().join("normal");
    let missing = base.path().join("disappearing");
    let mut filters = Interests::default();
    for (id, directory) in [&normal, &missing].into_iter().enumerate() {
        fs::create_dir(directory).expect("parent");
        let file = directory.join("entry");
        fs::write(&file, b"hello").expect("source");
        filters.add(id, &Route::resolve(&file).expect("route"), false);
    }
    fs::remove_file(missing.join("entry")).expect("remove the second file");
    fs::remove_dir(missing).expect("remove just the second parent before registration");
    let (mut session, failed) = Session::open(filters).expect("native event backend");
    assert_eq!(failed.into_iter().collect::<Vec<_>>(), vec![1]);
    assert!(
        session.retire().1.expect("watcher closure").finish(),
        "callback must release on partial registration"
    );
}

#[cfg(unix)]
#[test]
fn a_same_path_inode_replacement_changes_the_kqueue_registration() {
    let dir = TempDirGuard::new("replace-inode");
    let target = dir.path().join("rule-source");
    let staged = dir.path().join("next-rule-source");
    fs::write(&target, b"first").expect("write old source");
    fs::write(&staged, b"next!").expect("stage distinct inode");
    let old = Route::resolve(&target).expect("old watch registration");
    fs::rename(&staged, &target).expect("atomic same-path replacement");
    let new = Route::resolve(&target).expect("new watch registration");
    assert!(old.same_registration(&new, false), "the parent and path did not change");
    assert!(!old.same_registration(&new, true), "a file-owned watch must be replaced");
}

#[tokio::test]
async fn native_event_wakes_without_periodic_checks_and_recovers_after_overflow() {
    let dir = TempDirGuard::new("notify");
    let file = dir.path().join("event-source");
    fs::write(&file, b"before").expect("prepare ordinary file");
    let mut service = Monitor::start([(5, file.clone())]);
    assert_eq!(service.degradation(5), None);
    let old = Arc::clone(&service.session.as_ref().expect("registered").inbox);
    let staged = dir.path().join("staged");
    fs::write(&staged, b"change").expect("write replacement");
    fs::rename(&staged, &file).expect("atomic replacement");
    let signal = tokio::time::timeout(Duration::from_secs(30), service.next())
        .await
        .expect("native hint");
    assert!(!signal.reconfigured);
    let hint = signal
        .check(5, None)
        .expect("event for exact file or containing directory");
    if !Session::watch_file() {
        assert_eq!(hint, Check::Requested);
    }
    old.fail();
    let failure = service.next().await;
    assert!(failure.reconfigured);
    assert_eq!(service.degradation(5), Some("eventLoss"));
    assert_eq!(failure.check(5, None), Some(Check::Requested));
    assert!(service.session.is_none());
    service.retry = Some(Instant::now());
    let restored = service.next().await;
    assert!(restored.reconfigured);
    assert_eq!(restored.check(5, None), Some(Check::Requested));
    assert_eq!(service.degradation(5), None);
    let active = &service.session.as_ref().expect("replacement").inbox;
    assert!(!Arc::ptr_eq(&old, active));
    old.fail();
    assert_eq!(service.close().await, 0);
}

#[tokio::test]
async fn a_missing_source_can_rejoin_without_disturbing_healthy_files() {
    let dir = TempDirGuard::new("recover");
    let healthy = dir.path().join("healthy");
    let missing = dir.path().join("later");
    fs::write(&healthy, b"healthy").expect("first image");
    let mut service = Monitor::start([(0, healthy), (1, missing.clone())]);
    assert_eq!(service.degradation(0), None);
    assert_eq!(service.degradation(1), Some("unresolvedPath"));
    fs::write(&missing, b"returned").expect("restore source");
    service.retry = Some(Instant::now());
    let restored = service.next().await;
    assert!(restored.reconfigured);
    assert_eq!(service.degradation(1), None);
    assert_eq!(restored.check(1, None), Some(Check::Requested));
    assert_eq!(service.close().await, 0);
}
