// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A normal Windows reader can keep a retired file open without delete sharing.
use super::*;
use std::os::windows::fs::OpenOptionsExt;

fn rollover(hold_first: bool) -> (bool, bool, usize) {
    let dir = TestDirectory::new("independent-retirement");
    let store = Store::fixture(&dir.0, "fixture");
    let stop = CancellationToken::new();
    let now = now_unix_secs();
    issue(&store, &identity(), now).expect("first generation");
    let initial = current(&store).active.slot;
    issue(&store, &identity(), now + 1).expect("second generation");
    let standby = current(&store).active.slot;
    let first = store.slot_path(initial, "key");
    let second = store.slot_path(standby, "key");
    let pin = hold_first.then(|| {
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&first)
            .expect("hold the first slot open without delete sharing")
    });
    let newest = identity();
    issue(&store, &newest, now + 2).expect("third publication survives blocked cleanup");
    let selected = current(&store);
    assert_eq!(selected.previous.as_ref().map(|r| r.slot), Some(standby));
    assert_eq!(selected.retired.len(), usize::from(hold_first));
    let expires = selected.activated_at.expect("confirmed selection") + RETENTION_SECS;
    let fresh = Store::fixture(&dir.0, "fixture");
    fresh
        .reconcile(expires - 1, &stop)
        .expect("before standby expiry");
    assert!(second.is_file());
    if hold_first {
        assert!(matches!(
            fresh.acquire(expires - 1, &stop),
            Err(Fault::RetirementPending)
        ));
    }
    let snapshot = fresh
        .reconcile(expires, &stop)
        .expect("retire the second slot");
    assert!(
        snapshot
            .active
            .is_some_and(|a| a.key.cert == newest.certified.cert)
    );
    let head = current(&fresh);
    assert!(head.previous.is_none());
    assert_eq!(first.is_file(), hold_first);
    let second_left = second.is_file();
    let can_issue = match fresh.acquire(expires + 1, &stop) {
        Ok(_) => true,
        Err(Fault::RetirementPending) => false,
        Err(e) => panic!("unexpected issuance status: {e}"),
    };
    let retired = head.retired.len();
    drop(pin);
    let recovered = fresh
        .reconcile(expires + 2, &stop)
        .expect("reader released");
    assert_eq!(recovered.epoch, Some(selected.active.id));
    assert_eq!(current(&fresh).retired, Vec::<Slot>::new());
    assert!(!first.is_file() && !second.is_file());
    assert!(fresh.acquire(expires + 3, &stop).is_ok());
    println!(
        "retirement held={hold_first} second_present={second_left} retired={retired} can_issue={can_issue} recovered=true"
    );
    (can_issue, second_left, retired)
}

#[test]
fn a_reader_of_one_retired_generation_must_not_pin_an_unrelated_expired_slot() {
    assert_eq!(rollover(false), (true, false, 0));
    assert_eq!(rollover(true), (true, false, 1));
}
