// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{directory, fs, io, logger, new_registry};
use weneed_config_adapter::{NativeLogPlan, NativeLogRotationPlan};

#[test]
fn rotation_validates_existing_slots_before_open_and_again_before_pruning() {
    for (limit, obstacle) in [(1, 5), (4, 1), (4, 3), (4, 6), (1024, 900), (1024, 1028)] {
        let registry = new_registry();
        let dir = directory();
        let log = logger(&registry, &dir, "live", Some(limit));
        let path = dir.join("live");
        let key = NativeLogPlan::file_key(&path);
        let slot = dir.join(format!("live.{obstacle}"));
        fs::create_dir(&slot).expect("create reserved directory");
        fs::write(slot.join("keep"), b"keep").expect("protect marker");
        let policy = NativeLogRotationPlan {
            max_files: usize::try_from(limit)
                .expect("test limit")
                .try_into()
                .expect("positive retention"),
            ..NativeLogRotationPlan::default()
        };
        assert!(NativeLogRotationPlan::validate_paths([(path.as_path(), Some(policy))]).is_err());
        assert_eq!(
            log.activate()
                .expect_err("directory must block activation")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!path.exists());
        let safe = dir.join("safe");
        fs::rename(&slot, &safe).expect("move obstruction aside");
        log.activate().expect("acquire writer");
        let output = log.active_files().expect("active writer");
        output.write_line(&key, b"first").expect("initial line");
        let other = if obstacle == limit { limit + 1 } else { limit };
        let discard = dir.join(format!("live.{other}"));
        fs::write(&discard, b"expired").expect("pruning control");
        fs::rename(&safe, &slot).expect("obstruct active writer");
        for _ in 0..3 {
            let error = output
                .write_line(&key, b"more")
                .expect_err("non-regular archive");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        assert_eq!(
            fs::read(slot.join("keep")).expect("preserved directory"),
            b"keep"
        );
        assert_eq!(fs::read(&path).expect("live log"), b"first");
        assert_eq!(
            fs::read(&discard).expect("preflight precedes pruning"),
            b"expired"
        );
        fs::rename(&slot, &safe).expect("release slot");
        output.write_line(&key, b"more").expect("retry");
        assert_eq!(fs::read(path).expect("fresh live log"), b"more");
        assert!(!discard.exists());
        drop(output);
        drop(log);
        fs::remove_dir_all(dir).expect("remove preflight fixture");
    }
}

#[test]
fn rotation_does_not_move_a_replacement_live_directory() {
    let registry = new_registry();
    let dir = directory();
    let log = logger(&registry, &dir, "live", Some(4));
    log.activate().expect("open live target");
    let output = log.active_files().expect("live writer");
    let path = dir.join("live");
    let key = NativeLogPlan::file_key(&path);
    output.write_line(&key, b"first").expect("initial write");
    let original = dir.join("original");
    fs::rename(&path, &original).expect("move open log");
    fs::create_dir(&path).expect("install live directory");
    fs::write(path.join("keep"), b"keep").expect("protect directory");
    for _ in 0..2 {
        output
            .write_line(&key, b"more")
            .expect_err("live directory");
    }
    assert_eq!(
        fs::read(path.join("keep")).expect("same directory"),
        b"keep"
    );
    assert_eq!(fs::read(&original).expect("original content"), b"first");
    assert!(!dir.join("live.1").exists());
    drop(output);
    drop(log);
    fs::remove_dir_all(dir).expect("remove live replacement fixture");
}

#[cfg(unix)]
#[test]
fn rotation_preserves_special_entries_and_symlink_targets() {
    use std::os::unix::fs::symlink;
    for slot in ["live", "live.1", "live.3", "live.7", "live.1028"] {
        let registry = new_registry();
        let dir = directory();
        let limit = if slot == "live.1028" { 1024 } else { 3 };
        let log = logger(&registry, &dir, "live", Some(limit));
        log.activate().expect("open file");
        let path = dir.join("live");
        let key = NativeLogPlan::file_key(&path);
        let files = log.active_files().expect("active writer");
        files.write_line(&key, b"first").expect("initial write");
        if slot == "live" {
            fs::rename(&path, dir.join("original")).expect("move live file");
        }
        fs::write(dir.join("foreign"), b"keep").expect("create foreign data");
        let entry = dir.join(slot);
        symlink("foreign", &entry).expect("insert link");
        for _ in 0..2 {
            let error = files
                .write_line(&key, b"more")
                .expect_err("reject rotation through link");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(entry.is_symlink());
        assert_eq!(
            fs::read(dir.join("foreign")).expect("preserve foreign data"),
            b"keep"
        );
        fs::remove_file(&entry).expect("remove test link");
        let socket = std::os::unix::net::UnixDatagram::bind(&entry).expect("install socket");
        files
            .write_line(&key, b"more")
            .expect_err("socket must not move");
        assert!(entry.exists());
        drop((files, log, socket));
        fs::remove_dir_all(dir).expect("remove link fixture");
    }
}
