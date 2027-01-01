// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::cert_manager::fixtures::{TestDirectory, renewal_identity};
use std::fs::{self, File};

#[test]
fn preflight_keeps_an_existing_probe_and_the_issued_bundle() {
    let root = TestDirectory::new("probe-ownership");
    let prior = renewal_identity("prior.example.test");
    write_flat_fixture(&root.0, &prior.cert, &prior.key, &prior.meta).expect("initial bundle");
    let probe = root.0.join(format!(".write-probe-{}", std::process::id()));
    fs::write(&probe, b"unrelated file").expect("existing probe fixture");
    ensure_writable_dir(&root.0).expect("writable directory");
    assert_eq!(
        fs::read(probe).expect("preserve existing probe"),
        b"unrelated file"
    );
    let (active, meta) = load_warm_cert(&root.0, "fixture", None).expect("original bundle");
    assert_eq!(active.cert, prior.certified.cert);
    assert_eq!(meta, prior.meta);
    let entries = fs::read_dir(&root.0)
        .expect("scan fixture")
        .collect::<Result<Vec<_>, _>>()
        .expect("read directory entries");
    assert_eq!(entries.len(), 4);
}

#[test]
fn a_lost_temporary_name_does_not_delete_the_original_destination() {
    let root = TestDirectory::new("rename-failure");
    let destination = root.0.join("cert.pem");
    let temporary = root.0.join("pending");
    let moved = root.0.join("moved");
    fs::write(&destination, b"prior").expect("prior chain");
    let file = File::create_new(&temporary).expect("exclusive temporary file");
    fs::rename(&temporary, &moved).expect("move only our temporary name");
    let failure = finish_atomic_write(&destination, &temporary, file, b"replacement", false)
        .expect_err("missing source cannot replace a file");
    assert!(failure.contains("rename"), "{failure}");
    assert_eq!(
        fs::read(&moved).expect("write reached the original handle"),
        b"replacement"
    );
    assert_eq!(
        fs::read(&destination).expect("prior destination survives"),
        b"prior"
    );
}

#[test]
fn failed_write_cleans_only_the_temporary_file() {
    let root = TestDirectory::new("write-failure");
    let destination = root.0.join("cert.pem");
    let temporary = root.0.join("pending");
    fs::write(&destination, b"prior").expect("prior chain");
    fs::write(&temporary, b"temporary").expect("prepare temporary file");
    let handle = File::open(&temporary).expect("read-only temporary file");
    let error = finish_atomic_write(&destination, &temporary, handle, b"next", false)
        .expect_err("read-only write fails");
    assert!(error.contains("writ"), "{error}");
    assert_eq!(fs::read(&destination).expect("original chain"), b"prior");
    assert!(!temporary.try_exists().expect("check failed write cleanup"));
}

#[cfg(windows)]
#[test]
fn failed_sync_cannot_publish_a_temporary_file() {
    let root = TestDirectory::new("sync-failure");
    let destination = root.0.join("cert.meta.json");
    let temporary = root.0.join("pending");
    fs::write(&destination, b"prior").expect("prior record");
    fs::write(&temporary, b"next").expect("prepare temporary record");
    let handle = File::open(&temporary).expect("read-only handle");
    // On Windows FlushFileBuffers needs write access. An empty write
    // succeeds without issuing I/O, leaving sync_all as the failing step.
    assert!(handle.sync_all().is_err(), "fixture must deny flushing");
    let error = finish_atomic_write(&destination, &temporary, handle, b"", false)
        .expect_err("flush failure must be reported");
    assert!(error.contains("sync"), "{error}");
    assert_eq!(fs::read(&destination).expect("original metadata"), b"prior");
    assert!(!temporary.try_exists().expect("check failed sync cleanup"));
}

#[test]
fn a_successful_replacement_leaves_a_loadable_bundle_and_no_sidecars() {
    let root = TestDirectory::new("issued-replacement");
    for name in ["prior.example.test", "replacement.example.test"] {
        let new = renewal_identity(name);
        write_flat_fixture(&root.0, &new.cert, &new.key, &new.meta)
            .expect("persist issued bundle");
        let (active, meta) = load_warm_cert(&root.0, "fixture", None).expect("warm cache");
        assert_eq!(active.cert, new.certified.cert);
        assert_eq!(meta, new.meta);
        let mut names = fs::read_dir(&root.0)
            .expect("inspect publication")
            .map(|entry| entry.expect("directory entry").file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["cert.key", "cert.meta.json", "cert.pem"]);
    }
}
