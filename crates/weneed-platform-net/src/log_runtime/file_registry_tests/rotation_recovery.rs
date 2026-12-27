// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A failed move must leave newer input and previously shifted history intact.
use super::{directory, fs, io, logger, new_registry};
use std::path::Path;
use weneed_config_adapter::NativeLogPlan;

fn contents(dir: &Path, name: &str) -> Option<Vec<u8>> {
    match fs::read(dir.join(name)) {
        Ok(data) => Some(data),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => panic!("reading {name} in {dir:?}: {error}"),
    }
}

#[cfg(windows)]
fn deny_delete(path: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(path)
        .expect("deny rename while allowing reads and appends")
}

#[cfg(windows)]
fn locked_shift(limit: u32) {
    let registry = new_registry();
    let dir = directory();
    let runtime = logger(&registry, &dir, "live", Some(limit));
    runtime.activate().expect("open live writer");
    let output = runtime.active_files().expect("live output");
    let path = dir.join("live");
    let key = NativeLogPlan::file_key(&path);
    output.write_line(&key, b"first").expect("initial line");
    fs::write(dir.join("live.1"), b"A").expect("newer archive");
    fs::write(dir.join("live.2"), b"B").expect("older archive");
    if limit > 4 {
        fs::write(dir.join(format!("live.{}", limit - 2)), b"tail").expect("sparse archive");
    }
    let blocker = deny_delete(&dir.join("live.1"));
    let mut snapshots = Vec::new();
    for attempt in 1..=3 {
        let denied = output
            .write_line(&key, b"more")
            .expect_err("slot one is locked");
        assert_eq!(
            denied.raw_os_error(),
            Some(32),
            "attempt {attempt}: {denied}"
        );
        snapshots.push(contents(&dir, "live.3"));
    }
    output
        .write_line(&key, b"!")
        .expect("short line fits the still open file");
    drop(blocker);
    output
        .write_line(&key, b"more")
        .expect("resume after unlock");
    assert_eq!(contents(&dir, "live").as_deref(), Some(b"more".as_slice()));
    assert_eq!(
        contents(&dir, "live.1").as_deref(),
        Some(b"first!".as_slice())
    );
    assert_eq!(contents(&dir, "live.2").as_deref(), Some(b"A".as_slice()));
    assert_eq!(
        contents(&dir, "live.3").as_deref(),
        Some(b"B".as_slice()),
        "maxFiles={limit} attempted shifts: {snapshots:?}"
    );
    assert!(
        snapshots
            .iter()
            .all(|saved| saved.as_deref() == Some(b"B".as_slice()))
    );
    assert!(!dir.join("live.4").exists());
    if limit > 4 {
        assert_eq!(
            contents(&dir, &format!("live.{}", limit - 1)).as_deref(),
            Some(b"tail".as_slice())
        );
    }
    output
        .write_line(&key, b"third")
        .expect("first new rotation after recovery");
    assert_eq!(
        contents(&dir, "live.1").as_deref(),
        Some(b"more".as_slice())
    );
    assert_eq!(
        contents(&dir, "live.2").as_deref(),
        Some(b"first!".as_slice())
    );
    assert_eq!(contents(&dir, "live.3").as_deref(), Some(b"A".as_slice()));
    drop(output);
    drop(runtime);
    fs::remove_dir_all(dir).expect("remove locked shift fixture");
}

#[cfg(windows)]
#[test]
fn ordinary_shift_can_retry_the_same_locked_slot() {
    locked_shift(4);
}

#[cfg(windows)]
#[test]
fn sparse_shift_can_retry_the_same_locked_slot() {
    locked_shift(1024);
}

#[test]
fn a_directory_in_an_archive_slot_is_never_moved_or_pruned() {
    let registry = new_registry();
    let dir = directory();
    let runtime = logger(&registry, &dir, "live", Some(4));
    runtime.activate().expect("activate directory conflict");
    let output = runtime.active_files().expect("live output");
    let key = NativeLogPlan::file_key(&dir.join("live"));
    output.write_line(&key, b"first").expect("initial line");
    fs::create_dir(dir.join("live.1")).expect("blocking directory");
    fs::write(dir.join("live.1/foreign"), b"keep").expect("foreign data");
    fs::write(dir.join("live.2"), b"B").expect("older archive");
    for _ in 0..3 {
        output
            .write_line(&key, b"more")
            .expect_err("refuse directory archive");
    }
    assert_eq!(
        contents(&dir, "live.1/foreign").as_deref(),
        Some(b"keep".as_slice())
    );
    fs::rename(dir.join("live.1"), dir.join("foreign")).expect("clear obstruction");
    output
        .write_line(&key, b"more")
        .expect("resume after clearing obstruction");
    assert_eq!(
        contents(&dir, "live.1").as_deref(),
        Some(b"first".as_slice())
    );
    assert_eq!(contents(&dir, "live.3").as_deref(), Some(b"B".as_slice()));
    drop(output);
    drop(runtime);
    fs::remove_dir_all(dir).expect("remove blocked directory fixture");
}

#[cfg(windows)]
#[test]
fn disabling_then_widening_rotation_does_not_replay_a_partially_shifted_window() {
    let registry = new_registry();
    let dir = directory();
    let old = logger(&registry, &dir, "live", Some(4));
    old.activate().expect("initial activation");
    let earlier = old.active_files().expect("initial writer");
    let key = NativeLogPlan::file_key(&dir.join("live"));
    earlier.write_line(&key, b"first").expect("initial line");
    fs::write(dir.join("live.1"), b"A").expect("newer archive");
    fs::write(dir.join("live.2"), b"B").expect("older archive");
    let blocker = deny_delete(&dir.join("live.1"));
    for _ in 0..2 {
        let denied = earlier
            .write_line(&key, b"more")
            .expect_err("locked first archive");
        assert_eq!(denied.raw_os_error(), Some(32));
    }
    let paused = logger(&registry, &dir, "live", None);
    paused.activate().expect("stage disabled rotation");
    paused.commit_activated();
    earlier
        .write_line(&key, b"-append")
        .expect("old owner still writes without rotating");
    let next = logger(&registry, &dir, "live", Some(1024));
    next.activate().expect("stage wider window");
    next.commit_activated();
    let output = next.active_files().expect("replacement writer");
    drop(earlier);
    drop(old);
    drop(paused);
    drop(blocker);
    output
        .write_line(&key, b"more")
        .expect("resume after handoff");
    assert_eq!(
        contents(&dir, "live.1").as_deref(),
        Some(b"first-append".as_slice())
    );
    assert_eq!(contents(&dir, "live.2").as_deref(), Some(b"A".as_slice()));
    assert_eq!(contents(&dir, "live.3").as_deref(), Some(b"B".as_slice()));
    assert!(contents(&dir, "live.4").is_none());
    drop(output);
    drop(next);
    fs::remove_dir_all(dir).expect("remove handoff fixture");
}

#[cfg(windows)]
#[test]
fn a_narrower_policy_preserves_the_shifted_boundary_across_successive_locks() {
    let registry = new_registry();
    let dir = directory();
    let old = logger(&registry, &dir, "live", Some(1024));
    old.activate().expect("open sparse writer");
    let files = old.active_files().expect("active writer");
    let key = NativeLogPlan::file_key(&dir.join("live"));
    files.write_line(&key, b"first").expect("initial line");
    for (name, data) in [
        ("live.1", b"A"),
        ("live.2", b"B"),
        ("live.3", b"C"),
        ("live.4", b"D"),
    ] {
        fs::write(dir.join(name), data).expect("seed history");
    }
    let live = deny_delete(&dir.join("live"));
    let first = deny_delete(&dir.join("live.1"));
    let second = deny_delete(&dir.join("live.2"));
    let blocked = |slot: &str, tail: &str, expected: &[u8]| {
        for attempt in 1..=2 {
            let error = files
                .write_line(&key, b"more")
                .expect_err("sharing violation");
            assert_eq!(
                error.raw_os_error(),
                Some(32),
                "{slot} attempt {attempt}: {error}"
            );
            assert_eq!(
                contents(&dir, tail).as_deref(),
                Some(expected),
                "{slot} attempt {attempt}"
            );
        }
    };
    blocked("live.2", "live.5", b"D");
    drop(second);
    blocked("live.1", "live.3", b"B");
    let narrow = logger(&registry, &dir, "live", Some(4));
    narrow.activate().expect("prepare smaller window");
    narrow.commit_activated();
    blocked("live.1", "live.3", b"B");
    assert!(contents(&dir, "live.4").is_none());
    assert!(contents(&dir, "live.5").is_none());
    drop(first);
    blocked("live", "live.3", b"B");
    assert_eq!(contents(&dir, "live.2").as_deref(), Some(b"A".as_slice()));
    files
        .write_line(&key, b"!")
        .expect("live handle survives blocked rename");
    drop(live);
    narrow
        .active_files()
        .expect("new writer")
        .write_line(&key, b"more")
        .expect("finish on new generation");
    for (name, data) in [
        ("live", "more"),
        ("live.1", "first!"),
        ("live.2", "A"),
        ("live.3", "B"),
    ] {
        assert_eq!(
            contents(&dir, name).as_deref(),
            Some(data.as_bytes()),
            "{name}"
        );
    }
    drop((files, old, narrow));
    fs::remove_dir_all(dir).expect("remove shrink fixture");
}
