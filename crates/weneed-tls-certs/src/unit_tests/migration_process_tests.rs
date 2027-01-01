// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each child exits without running Rust destructors. The parent reopens the
//! same isolated store and checks both the committed material and the originals.
use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ACTION: &str = "WENEED_SYNTHETIC_IMPORT_EXIT";
const FOLDER: &str = "WENEED_SYNTHETIC_IMPORT_FOLDER";
const TEST: &str = "cert_manager::generation::tests::legacy_migration::process::interrupted_import_and_disposal_recover_from_the_recorded_boundary";
const IMPORT: [&str; 8] = [
    "intent",
    "private-key",
    "chain",
    "verified",
    "renamed",
    "committed",
    "legacy-window",
    "legacy-warning",
];
const DISPOSAL: [&str; 5] = [
    "legacy-pinned",
    "legacy-removing",
    "legacy-metadata-removed",
    "legacy-key-removed",
    "legacy-chain-removed",
];

fn child(boundary: &str) {
    let step = IMPORT
        .into_iter()
        .chain(DISPOSAL)
        .find(|item| *item == boundary)
        .expect("recognized interruption");
    let folder = std::env::var(FOLDER).expect("private child directory");
    let suffix = folder
        .strip_prefix("legacy-interrupt-")
        .expect("synthetic name");
    assert!(suffix.len() == 32 && suffix.bytes().all(|v| v.is_ascii_hexdigit()));
    let dir = std::env::temp_dir().join(folder);
    assert_eq!(
        fs::read(dir.join("fixture.marker")).expect("fixture marker"),
        b"local import"
    );
    let live = registry();
    let when = if IMPORT.contains(&step) {
        START
    } else {
        START + RETENTION + 3600
    };
    set_time(&live, when);
    EXIT_AT.set(Some(step));
    let store = Store::fixture(&dir, "fixture").for_registry(&live);
    store
        .reconcile(when, &CancellationToken::new())
        .expect("controlled maintenance");
    panic!("missing controlled exit {step}");
}

fn run_child(dir: &TestDirectory, boundary: &str) {
    fs::write(dir.0.join("fixture.marker"), b"local import").expect("mark unique fixture");
    let mut process = Command::new(std::env::current_exe().expect("test program"))
        .args(["--exact", TEST, "--nocapture"])
        .env(ACTION, boundary)
        .env(FOLDER, dir.0.file_name().expect("test name"))
        .stdin(Stdio::null())
        .spawn()
        .expect("start import owner");
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(done) = process.try_wait().expect("child outcome") {
            assert_eq!(done.code(), Some(43), "child boundary {boundary}");
            break;
        }
        if Instant::now() >= deadline {
            process.kill().expect("stop stalled owner");
            process.wait().expect("reap stalled owner");
            panic!("child failed to reach {boundary}");
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
}

fn interrupted_import(boundary: &str) {
    let dir = TestDirectory::new("legacy-interrupt");
    let source = seed(&dir);
    run_child(&dir, boundary);
    check_files(&dir, [true; 3]);
    let live = registry();
    set_time(&live, START + 3600);
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    let late = matches!(boundary, "legacy-window" | "legacy-warning");
    let original = late.then(|| times(&store));
    let restored = store
        .reconcile(START, &stop)
        .expect("recover interrupted migration");
    assert!(
        restored
            .active
            .is_some_and(|a| a.key.cert == source.certified.cert)
    );
    let window = times(&store);
    if let Some(saved) = original {
        assert_eq!(window, saved);
    } else {
        assert!(window.0 >= (START + 3600) * 1000);
    }
    check_files(&dir, [true; 3]);
    set_time(&live, START + RETENTION + 7200);
    store
        .reconcile(START, &stop)
        .expect("finish original cleanup");
    assert_eq!(times(&store), window);
    check_files(&dir, [false; 3]);
    println!("import_exit={boundary} active=true fixed_deadline=true recovered=true");
}

fn interrupted_cleanup(boundary: &str, external: bool) {
    let dir = TestDirectory::new("legacy-interrupt");
    let source = seed(&dir);
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    set_time(&live, START);
    let epoch = store
        .reconcile(START, &stop)
        .expect("confirmed import")
        .epoch;
    let original = times(&store);
    run_child(&dir, boundary);
    let present = match boundary {
        "legacy-pinned" | "legacy-removing" => [true; 3],
        "legacy-metadata-removed" => [true, true, false],
        "legacy-key-removed" => [true, false, false],
        "legacy-chain-removed" => [false; 3],
        _ => panic!("unexpected boundary"),
    };
    check_files(&dir, present);
    assert_eq!(times(&store), original);
    set_time(&live, START + 1800);
    store
        .reconcile(START, &stop)
        .expect("earlier corrected time");
    check_files(&dir, present);
    if external {
        assert_eq!(boundary, "legacy-key-removed");
        fs::write(dir.0.join("cert.key"), source.key.as_bytes()).expect("unrelated new key object");
    }
    set_time(&live, START + RETENTION + 7200);
    let observed = store
        .reconcile(START, &stop)
        .expect("resume deletion intent");
    assert_eq!(observed.epoch, epoch);
    assert!(
        observed
            .active
            .is_some_and(|a| a.key.cert == source.certified.cert)
    );
    assert_eq!(times(&store), original);
    if external {
        check_files(&dir, [true, true, false]);
        assert_eq!(journal(&store)["window"]["state"], "preserved");
    } else {
        check_files(&dir, [false; 3]);
        assert_eq!(journal(&store)["window"]["state"], "removed");
    }
    println!("cleanup_exit={boundary} external={external} active=true fixed_deadline=true");
}

#[test]
fn interrupted_import_and_disposal_recover_from_the_recorded_boundary() {
    if let Ok(boundary) = std::env::var(ACTION) {
        child(&boundary);
        return;
    }
    for boundary in IMPORT {
        interrupted_import(boundary);
    }
    for boundary in DISPOSAL {
        interrupted_cleanup(boundary, false);
    }
    interrupted_cleanup("legacy-key-removed", true);
}
