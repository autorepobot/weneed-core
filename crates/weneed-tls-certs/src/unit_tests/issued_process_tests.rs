// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Supplemental local-only exercise using a separate process per boundary.
use super::*;
use crate::cert_crypto::sha256_hex;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const OPERATION: &str = "WENEED_ISSUED_CERTIFICATE_ACTION";
const LOCATION: &str = "WENEED_ISSUED_CERTIFICATE_FIXTURE";
const NAME: &str = "cert_manager::generation::tests::process_checks::interrupted_generation_owner";
const PREFIX: &str = "interrupted-generation-";

fn child(action: &str) {
    let name = std::env::var(LOCATION).expect("fixture name");
    let suffix = name.strip_prefix(PREFIX).expect("synthetic directory");
    assert!(suffix.len() == 32 && suffix.bytes().all(|v| v.is_ascii_hexdigit()));
    let dir = std::env::temp_dir().join(name);
    assert_eq!(
        fs::read(dir.join("fixture.marker")).expect("owner proof"),
        b"loopback"
    );
    let store = Store::fixture(&dir, "fixture");
    let stop = CancellationToken::new();
    let now = now_unix_secs();
    match action {
        "competitor" => {
            assert!(matches!(store.acquire(now, &stop), Err(Fault::Busy)));
            assert!(store.inspect(now).expect("read during issuance").is_some());
        }
        "reader" => {
            assert!(matches!(store.inspect(now), Err(Fault::Busy)));
        }
        _ => {
            let b = renewal_identity("shared.example.test");
            fs::write(
                dir.join("expected.sha256"),
                sha256_hex(b.certified.cert[0].as_ref()),
            )
            .expect("test evidence");
            let stage = [
                "intent",
                "private-key",
                "chain",
                "verified",
                "renamed",
                "committed",
            ]
            .into_iter()
            .find(|name| *name == action)
            .expect("recognized boundary");
            EXIT_AT.set(Some(stage));
            publish(&store, &b, now);
            panic!("publication passed the requested exit point");
        }
    }
}

fn invoke(dir: &Path, action: &str, code: i32) {
    let mut process = Command::new(std::env::current_exe().expect("local test executable"))
        .args(["--exact", NAME, "--nocapture"])
        .env(OPERATION, action)
        .env(LOCATION, dir.file_name().expect("unique fixture"))
        .stdin(Stdio::null())
        .spawn()
        .expect("synthetic worker");
    let limit = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = process.try_wait().expect("observe worker") {
            assert_eq!(status.code(), Some(code), "child action {action}");
            break;
        }
        if Instant::now() >= limit {
            process.kill().expect("stop test worker");
            process.wait().expect("reap test worker");
            panic!("test worker did not complete {action}");
        }
        std::thread::park_timeout(Duration::from_millis(10));
    }
}

#[test]
fn interrupted_generation_owner() {
    if let Ok(action) = std::env::var(OPERATION) {
        child(&action);
        return;
    }
    let a = renewal_identity("shared.example.test");
    let old = sha256_hex(a.certified.cert[0].as_ref());
    let stop = CancellationToken::new();
    for action in [
        "competitor",
        "reader",
        "intent",
        "private-key",
        "chain",
        "verified",
        "renamed",
        "committed",
    ] {
        let dir = TestDirectory::new("interrupted-generation");
        fs::write(dir.0.join("fixture.marker"), b"loopback").expect("mark isolated fixture");
        let store = Store::fixture(&dir.0, "fixture");
        let now = now_unix_secs();
        publish(&store, &a, now);
        if action == "competitor" {
            let _lease = store.acquire(now, &stop).expect("issuer");
            invoke(&dir.0, action, 0);
            println!(
                "another process was excluded from issuance but read the committed generation"
            );
            continue;
        }
        if action == "reader" {
            let _lock = Guard::storage(&store.root).expect("writer");
            invoke(&dir.0, action, 0);
            println!("a competing storage operation reported busy, not absent");
            continue;
        }
        invoke(&dir.0, action, 43);
        let new = fs::read_to_string(dir.0.join("expected.sha256")).expect("candidate identity");
        if action == "renamed" {
            assert!(matches!(store.inspect(now), Err(Fault::Unconfirmed)));
        } else {
            let visible = store
                .inspect(now)
                .expect("inspect")
                .expect("prior or committed");
            assert_eq!(
                sha256_hex(visible.key.cert[0].as_ref()),
                if action == "committed" { &new } else { &old }.as_str()
            );
        }
        let recovered = store
            .reconcile(now, &stop)
            .expect("recover")
            .active
            .expect("current generation");
        let use_new = matches!(action, "chain" | "verified" | "renamed" | "committed");
        assert_eq!(
            sha256_hex(recovered.key.cert[0].as_ref()),
            if use_new { &new } else { &old }.as_str()
        );
        assert_eq!(
            crate::cert_crypto::compute_ari_cert_id(recovered.key.cert[0].as_ref()),
            recovered.meta.ari_cert_id
        );
        assert!(
            store.acquire(now, &stop).is_ok(),
            "dead process must release both file locks"
        );
        println!(
            "child exit=43 boundary={action} current={}",
            if use_new { "new" } else { "previous" }
        );
    }
}
