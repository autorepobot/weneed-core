// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{LogRuntime, Registry};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fs, io};
use weneed_config_adapter::load_core_config_json_at;

mod entry_safety;
mod format_handoff;
mod rotation_recovery;

fn directory() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..64 {
        let root = std::env::temp_dir().join(format!(
            "weneed-log-registry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&root) {
            Ok(()) => return root,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("create isolated log directory: {e}"),
        }
    }
    panic!("could not reserve an isolated log directory")
}

fn new_registry() -> Arc<Registry> {
    Arc::default()
}

fn logger(
    registry: &Arc<Registry>,
    dir: &Path,
    file: &str,
    max_files: Option<u32>,
) -> Arc<LogRuntime> {
    let mut sink = serde_json::json!({"type":"file","path":file});
    if let Some(n) = max_files {
        sink["rotation"] = serde_json::json!({"maxBytes":8,"maxFiles":n});
    }
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},"log":{"runtime":{"outputs":[sink]}}},
        "inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10921},"settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"d","protocol":"direct"}],
        "route":{"final":"d"}
    });
    let plan = load_core_config_json_at(&config.to_string(), dir).expect("parse log fixture");
    LogRuntime::new_prepared_in(plan.log(), registry)
}

fn conflict(log: &LogRuntime) {
    let error = log
        .activate()
        .expect_err("archive conflicts with live output");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
}

#[test]
fn log_registry_rechecks_writer_format_when_distinct_planned_paths_converge() {
    use weneed_config_adapter::{NativeLogFormat, NativeLogOutputTarget};
    let registry = new_registry();
    let dir = directory();
    let mut plan = logger(&registry, &dir, "live", None).plan.clone();
    let mut alias = plan.runtime.outputs[0].clone();
    let NativeLogOutputTarget::File { canonical_key, .. } = &mut alias.target else {
        panic!("test fixture must have a file output")
    };
    // The two output keys were distinct when the configuration was validated.
    *canonical_key = weneed_config_adapter::NativeLogPlan::file_key(&dir.join("other"));
    alias.format = NativeLogFormat::Json;
    plan.runtime.outputs = Box::new([plan.runtime.outputs[0].clone(), alias]);
    conflict(&LogRuntime::new_prepared_in(&plan, &registry));
    assert!(
        !dir.join("live").exists(),
        "reject before opening the writer"
    );
    fs::remove_dir_all(dir).expect("remove converging aliases fixture");
}

#[cfg(windows)]
#[test]
fn log_registry_retries_rotation_after_windows_releases_a_delete_lock() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let registry = new_registry();
    let dir = directory();
    let runtime = logger(&registry, &dir, "live", Some(3));
    runtime.activate().expect("acquire log writer");
    let files = runtime.active_files().expect("active writer");
    let path = dir.join("live");
    let key = weneed_config_adapter::NativeLogPlan::file_key(&path);
    fs::write(dir.join("live.1"), b"prior").expect("create earlier archive");
    files.write_line(&key, b"first").expect("first payload");
    let blocker = fs::OpenOptions::new()
        .read(true)
        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, without FILE_SHARE_DELETE.
        .open(&path)
        .expect("hold the live name");
    let denied = files
        .write_line(&key, b"next")
        .expect_err("rotation must be denied");
    assert_eq!(denied.raw_os_error(), Some(32), "{denied}");
    files.write_line(&key, b"next").expect_err("still locked");
    drop(blocker);
    files
        .write_line(&key, b"next")
        .expect("retry the failed rotation");
    assert_eq!(fs::read(path).expect("new log"), b"next");
    assert_eq!(fs::read(dir.join("live.1")).expect("old log"), b"first");
    assert_eq!(
        fs::read(dir.join("live.2")).expect("prior archive"),
        b"prior"
    );
    drop(files);
    drop(runtime);
    fs::remove_dir_all(dir).expect("remove Windows rotation fixture");
}

#[test]
fn log_registry_rotates_sparse_slots_without_touching_similar_names() {
    let registry = new_registry();
    let dir = directory();
    let runtime = logger(&registry, &dir, "live", Some(1024));
    runtime.activate().expect("acquire log writer");
    let files = runtime.active_files().expect("active writer");
    let key = weneed_config_adapter::NativeLogPlan::file_key(&dir.join("live"));
    for name in [
        "live.1",
        "live.2",
        "live.789",
        "live.1023",
        "live.1028",
        "live.1029",
        "live.01",
        "other.789",
    ] {
        fs::write(dir.join(name), name).expect("create sparse archive");
    }
    files.write_line(&key, b"first").expect("first payload");
    files.write_line(&key, b"next").expect("rotate payload");
    for (name, data) in [
        ("live", "next"),
        ("live.1", "first"),
        ("live.2", "live.1"),
        ("live.3", "live.2"),
        ("live.790", "live.789"),
        ("live.1029", "live.1029"),
        ("live.01", "live.01"),
        ("other.789", "other.789"),
    ] {
        assert_eq!(
            fs::read_to_string(dir.join(name)).expect("read archive"),
            data
        );
    }
    for name in ["live.789", "live.1023", "live.1028"] {
        assert!(!dir.join(name).exists(), "{name}");
    }
    drop(files);
    drop(runtime);
    fs::remove_dir_all(dir).expect("remove sparse archives");
}

#[cfg(unix)]
#[test]
fn log_registry_keeps_rotating_in_the_directory_opened_at_activation() {
    use std::os::unix::fs::symlink;
    let registry = new_registry();
    let dir = directory();
    let original = dir.join("original");
    let other = dir.join("other");
    fs::create_dir(&original).expect("create original directory");
    fs::create_dir(&other).expect("create other directory");
    let alias = dir.join("alias");
    symlink(&original, &alias).expect("link original directory");
    let key = weneed_config_adapter::NativeLogPlan::file_key(&alias.join("live"));
    let runtime = logger(&registry, &alias, "live", Some(2));
    runtime.activate().expect("activate on original directory");
    let files = runtime.active_files().expect("active writer");
    files.write_line(&key, b"first").expect("first payload");
    fs::write(other.join("live.1"), b"keep").expect("unrelated archive");
    fs::remove_file(&alias).expect("release first link");
    symlink(&other, &alias).expect("retarget alias");
    files
        .write_line(&key, b"next")
        .expect("write after directory switch");
    assert_eq!(
        fs::read(original.join("live.1")).expect("old log"),
        b"first"
    );
    assert_eq!(fs::read(original.join("live")).expect("new log"), b"next");
    assert_eq!(
        fs::read(other.join("live.1")).expect("unrelated file"),
        b"keep"
    );
    assert!(!other.join("live").exists());
    drop(files);
    drop(runtime);
    fs::remove_dir_all(dir).expect("remove directory switch fixture");
}

#[test]
fn log_registry_reserves_pending_slots_and_releases_them_on_rollback() {
    let registry = new_registry();
    let dir = directory();
    let original = logger(&registry, &dir, "live", None);
    original.activate().expect("open live writer");
    let candidate = logger(&registry, &dir, "live", Some(2));
    candidate.activate().expect("stage rotation");
    let slot = logger(&registry, &dir, "live.6", None);
    conflict(&slot);
    assert!(!dir.join("live.6").exists(), "conflict must precede open");
    drop(candidate);
    slot.activate().expect("rollback must release staged slots");
    conflict(&logger(&registry, &dir, "live", Some(2)));
    drop(slot);
    let committed = logger(&registry, &dir, "live", Some(2));
    committed.activate().expect("rotation after slot release");
    committed.commit_activated();
    drop(committed);
    conflict(&logger(&registry, &dir, "live.6", None));
    drop(original);
    logger(&registry, &dir, "live.6", None)
        .activate()
        .expect("released writer");
    fs::remove_dir_all(dir).expect("remove isolated registry files");
}

#[test]
fn log_registry_refuses_rotation_over_another_live_generation() {
    let registry = new_registry();
    let dir = directory();
    let slot = logger(&registry, &dir, "live.1", None);
    slot.activate()
        .expect("acquire archive name before rotation");
    let rotating = logger(&registry, &dir, "live", Some(1));
    conflict(&rotating);
    assert!(!dir.join("live").exists());
    drop(slot);
    rotating.activate().expect("acquire rotation after release");
    conflict(&logger(&registry, &dir, "live.5", None));
    drop(rotating);
    fs::remove_dir_all(dir).expect("remove isolated registry files");
}

#[cfg(unix)]
#[test]
fn log_registry_checks_the_reused_writer_path_not_only_the_new_request() {
    use std::os::unix::fs::symlink;
    let registry = new_registry();
    let dir = directory();
    fs::write(dir.join("live"), b"keep").expect("create real log");
    symlink("live", dir.join("old")).expect("create old writer alias");
    let old = logger(&registry, &dir, "old", None);
    old.activate().expect("open through alias");
    let rotating = logger(&registry, &dir, "live", Some(2));
    conflict(&rotating);
    drop(old);
    rotating.activate().expect("fresh writer uses real entry");
    drop(rotating);
    assert_eq!(fs::read(dir.join("live")).expect("preserved log"), b"keep");
    assert!(dir.join("old").is_symlink());
    fs::remove_dir_all(dir).expect("remove old alias");
}

#[test]
fn separate_registries_keep_distinct_active_generations() {
    let first_registry = new_registry();
    let second_registry = new_registry();
    let first_dir = directory();
    let second_dir = directory();
    let first = logger(&first_registry, &first_dir, "live", Some(4));
    let second = logger(&second_registry, &second_dir, "live", Some(4));
    first.activate().expect("activate first registry");
    second.activate().expect("activate second registry");
    assert_eq!(first_registry.lock().unwrap().len(), 1);
    assert_eq!(second_registry.lock().unwrap().len(), 1);
    drop((first, second));
    fs::remove_dir_all(first_dir).expect("remove first registry fixture");
    fs::remove_dir_all(second_dir).expect("remove second registry fixture");
}
