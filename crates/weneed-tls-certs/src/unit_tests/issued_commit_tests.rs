// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fail at the boundary of one storage operation on the current test thread.
use super::*;
use crate::cert_crypto::now_unix_secs;
use crate::cert_manager::fixtures::{Identity, TestDirectory, registry, renewal_identity};
use crate::cert_manager::generation::Publication;
use std::{cell::Cell, fs};

#[path = "selection_time_tests.rs"]
mod selection_time;

#[cfg(windows)]
#[path = "retirement_independence_tests.rs"]
mod storage_decisions;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Select,
    SyncSelection,
    RecordActivation,
    SyncRetirement,
    ClearRetirement,
}

thread_local! {
    static FAIL_ONCE: Cell<Option<Operation>> = const { Cell::new(None) };
    static AT_CONFIRMATION: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

impl Store<'_> {
    pub(in crate::cert_manager) fn before_confirmation(action: impl FnOnce() + 'static) {
        assert!(AT_CONFIRMATION.replace(Some(Box::new(action))).is_none());
    }

    pub(in crate::cert_manager) fn active_marker(&self) -> ([u8; 16], std::path::PathBuf) {
        let item = current(self).active;
        (item.id, self.slot_path(item.slot, "key"))
    }

    pub(in crate::cert_manager) fn has_standby(&self, id: [u8; 16]) -> bool {
        current(self).previous.is_some_and(|item| item.id == id)
    }

    // The current-thread mock server arms the same one-shot interruption as
    // the synchronous storage tests. The returned assertion must be consumed.
    pub(in crate::cert_manager) fn interrupt_confirmation() -> impl FnOnce() {
        assert_eq!(FAIL_ONCE.replace(Some(Operation::SyncSelection)), None);
        || assert_eq!(FAIL_ONCE.get(), None, "confirmation fault was not reached")
    }
}

pub(super) fn before(what: Operation) -> Result<()> {
    if what == Operation::SyncSelection
        && let Some(action) = AT_CONFIRMATION.take()
    {
        action();
    }
    if FAIL_ONCE.get() == Some(what) {
        FAIL_ONCE.set(None);
        return Err(Fault::Write);
    }
    Ok(())
}

fn issue(store: &Store<'_>, leaf: &Identity, now: u64) -> Result<Publication> {
    let stop = CancellationToken::new();
    store
        .acquire(now, &stop)?
        .commit(&leaf.cert, &leaf.key, &leaf.meta, now, &stop)
}

fn current(store: &Store<'_>) -> Manifest {
    store
        .current()
        .expect("read selector")
        .expect("selected generation")
}

fn identity() -> Identity {
    renewal_identity("shared.example.test")
}

#[test]
fn a_rejected_rename_is_an_ordinary_failure_and_preserves_the_original() {
    let dir = TestDirectory::new("before-rename");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let prior = identity();
    issue(&store, &prior, now).expect("publish previous");
    let original = current(&store).active.id;
    FAIL_ONCE.set(Some(Operation::Select));
    let outcome = issue(&store, &identity(), now + 1);
    assert_eq!(FAIL_ONCE.get(), None);
    assert!(matches!(outcome, Err(Fault::Write)));
    assert_eq!(current(&store).active.id, original);
    assert!(
        !store
            .root
            .join(PENDING)
            .try_exists()
            .expect("no leftover intent")
    );
    let seen = store
        .reconcile(now + 2, &CancellationToken::new())
        .expect("restart");
    assert_eq!(seen.active.expect("old").key.cert, prior.certified.cert);
}

#[test]
fn rename_without_directory_sync_needs_confirmation_before_another_order() {
    let dir = TestDirectory::new("uncertain-selection");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let prior = identity();
    let next = identity();
    issue(&store, &prior, now).expect("publish original");
    let old = current(&store).active;
    let verify_interruption = Store::interrupt_confirmation();
    let outcome = issue(&store, &next, now + 1);
    verify_interruption();
    let Err(error) = outcome else {
        panic!("reported a durable commit before syncing")
    };
    assert_eq!(FAIL_ONCE.get(), None);
    let selected = current(&store).active;
    assert_ne!(selected.id, old.id);
    assert_eq!(
        store
            .verified(&selected)
            .expect("complete selection")
            .key
            .cert,
        next.certified.cert
    );
    assert_eq!(
        store.verified(&old).expect("original retained").key.cert,
        prior.certified.cert
    );
    assert_eq!(error, Fault::Unconfirmed);
    assert!(matches!(store.inspect(now + 1), Err(Fault::Unconfirmed)));
    assert_eq!(current(&store).activated_at, None);
    FAIL_ONCE.set(Some(Operation::SyncSelection));
    assert!(
        matches!(
            store.acquire(now + 2, &CancellationToken::new()),
            Err(Fault::Unconfirmed)
        ),
        "do not renew until confirmation succeeds"
    );
    assert_eq!(FAIL_ONCE.get(), None);
    assert_eq!(current(&store).active.id, selected.id);
    let fresh = Store::fixture(&dir.0, "fixture");
    let seen = fresh
        .reconcile(now + 2, &CancellationToken::new())
        .expect("confirm selected generation");
    assert_eq!(seen.epoch, Some(selected.id));
    assert_eq!(seen.active.expect("recover").key.cert, next.certified.cert);
}

#[test]
fn a_failed_retirement_record_does_not_turn_success_into_issuance_failure() {
    let dir = TestDirectory::new("retirement-record");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    issue(&store, &identity(), now).expect("first");
    let first = current(&store).active.slot;
    issue(&store, &identity(), now + 1).expect("second");
    let next = identity();
    FAIL_ONCE.set(Some(Operation::ClearRetirement));
    let outcome = issue(&store, &next, now + 2);
    assert_eq!(FAIL_ONCE.get(), None);
    let committed = current(&store);
    assert_eq!(committed.retired, [first]);
    assert_eq!(
        store
            .verified(&committed.active)
            .expect("valid new selection")
            .key
            .cert,
        next.certified.cert
    );
    assert_eq!(
        outcome.expect("only housekeeping failed").active.key.cert,
        next.certified.cert
    );
    let fresh = Store::fixture(&dir.0, "fixture");
    fresh
        .reconcile(now + 3, &CancellationToken::new())
        .expect("retry maintenance");
    let reconciled = current(&fresh);
    assert_eq!(reconciled.active.id, committed.active.id);
    assert_eq!(reconciled.retired, Vec::<Slot>::new());
}

#[test]
fn blocked_retirement_never_hides_the_new_generation_from_reconciliation() {
    let dir = TestDirectory::new("retirement-blocker");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    issue(&store, &identity(), now).expect("first");
    let first = current(&store).active.slot;
    let key = store.slot_path(first, "key");
    let saved = dir.0.join("retained.key");
    issue(&store, &identity(), now + 1).expect("second");
    fs::rename(&key, &saved).expect("preserve original");
    fs::create_dir(&key).expect("non-file must not be deleted");
    let next = identity();
    let outcome = issue(&store, &next, now + 2);
    let selected = current(&store);
    assert_eq!(selected.retired, [first]);
    let fresh = Store::fixture(&dir.0, "fixture");
    let stop = CancellationToken::new();
    let disk = fresh
        .inspect(now + 3)
        .expect("read selection")
        .expect("third generation");
    assert_eq!(disk.key.cert, next.certified.cert);
    let active = fresh
        .reconcile(now + 3, &stop)
        .expect("service survives blocked retirement");
    assert_eq!(active.epoch, Some(selected.active.id));
    assert_eq!(
        active.active.expect("active generation").key.cert,
        disk.key.cert
    );
    assert_eq!(
        outcome.expect("publication completed").active.key.cert,
        disk.key.cert
    );
    assert_eq!(current(&fresh).retired, [first]);
    assert!(matches!(
        fresh.acquire(now + 3, &stop),
        Err(Fault::RetirementPending)
    ));
    assert!(key.is_dir());
    fs::remove_dir(&key).expect("remove test blocker");
    fs::rename(&saved, &key).expect("restore test key");
    fresh
        .reconcile(now + 4, &stop)
        .expect("retry after unblocking");
    assert_eq!(current(&fresh).retired, Vec::<Slot>::new());
    assert!(!key.try_exists().expect("retirement complete"));
    assert_eq!(current(&fresh).active.id, selected.active.id);
}

#[test]
fn standby_time_does_not_include_the_time_spent_preparing_a_publication() {
    let dir = TestDirectory::new("activation-time");
    let live = registry();
    let store = Store::fixture(&dir.0, "fixture").for_registry(&live);
    let earlier = live
        .ntp_clock()
        .now_unix_secs()
        .checked_sub(3600)
        .expect("synthetic start");
    issue(&store, &identity(), earlier).expect("prior");
    let previous = current(&store).active.slot;
    let before_switch = live.ntp_clock().now_unix_secs();
    issue(&store, &identity(), earlier + 1).expect("delayed switch");
    let after_switch = live.ntp_clock().now_unix_secs();
    let effective = current(&store).activated_at.expect("activation marker");
    assert!((before_switch..=after_switch).contains(&effective));
    // Simulate a restart at explicit times. A live provider samples its
    // adjusted clock independently of the caller's earlier cycle time.
    let fresh = Store::fixture(&dir.0, "fixture");
    let stop = CancellationToken::new();
    let key = store.slot_path(previous, "key");
    fresh
        .reconcile(before_switch + RETENTION_SECS - 1, &stop)
        .expect("before original deadline");
    assert!(
        key.try_exists().expect("previous key"),
        "preparation shortened the standby period"
    );
    fresh
        .reconcile(after_switch + RETENTION_SECS, &stop)
        .expect("reclaim");
    assert!(
        !key.try_exists().expect("expired key"),
        "restart extended the standby period"
    );
}

#[test]
fn an_interrupted_activation_retries_locally_and_retains_the_first_confirmed_time() {
    let dir = TestDirectory::new("retry-activation");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    issue(&store, &identity(), now).expect("first");
    let previous = current(&store).active.slot;
    let next = identity();
    FAIL_ONCE.set(Some(Operation::RecordActivation));
    assert!(matches!(
        issue(&store, &next, now + 1),
        Err(Fault::Unconfirmed)
    ));
    assert_eq!(FAIL_ONCE.get(), None);
    let receipt = current(&store);
    assert_eq!(receipt.activated_at, None);
    assert!(store.slot_path(previous, "key").is_file());
    let fresh = Store::fixture(&dir.0, "fixture");
    let confirmed_at = now + 7200;
    let snapshot = fresh
        .reconcile(confirmed_at, &stop)
        .expect("confirm locally");
    assert_eq!(snapshot.epoch, Some(receipt.active.id));
    assert_eq!(
        snapshot.active.expect("selected").key.cert,
        next.certified.cert
    );
    assert_eq!(current(&fresh).activated_at, Some(confirmed_at));
    fresh
        .reconcile(confirmed_at + RETENTION_SECS - 1, &stop)
        .expect("restart");
    assert_eq!(current(&fresh).activated_at, Some(confirmed_at));
    assert!(fresh.slot_path(previous, "key").is_file());
    fresh
        .reconcile(confirmed_at + RETENTION_SECS, &stop)
        .expect("finish retirement");
    assert!(
        !fresh
            .slot_path(previous, "key")
            .try_exists()
            .expect("old key")
    );
}

#[test]
fn retirement_is_not_forgotten_if_directory_sync_fails_after_unlinking() {
    let dir = TestDirectory::new("retry-retirement-sync");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    issue(&store, &identity(), now).expect("first");
    let first = current(&store).active.slot;
    issue(&store, &identity(), now + 1).expect("second");
    let next = identity();
    FAIL_ONCE.set(Some(Operation::SyncRetirement));
    let received = issue(&store, &next, now + 2).expect("selected despite cleanup sync failure");
    assert_eq!(received.active.key.cert, next.certified.cert);
    assert_eq!(FAIL_ONCE.get(), None);
    assert_eq!(current(&store).retired, [first]);
    assert!(
        !store
            .slot_path(first, "key")
            .try_exists()
            .expect("file already removed")
    );
    let fresh = Store::fixture(&dir.0, "fixture");
    let active = fresh
        .reconcile(now + 3, &stop)
        .expect("retry sync")
        .active
        .expect("current");
    assert_eq!(active.key.cert, next.certified.cert);
    assert_eq!(current(&fresh).retired, Vec::<Slot>::new());
}

#[test]
fn retirement_progress_requires_a_confirmed_record_for_each_reusable_slot() {
    for operation in [Operation::SyncRetirement, Operation::ClearRetirement] {
        let dir = TestDirectory::new("two-retired-slots");
        let store = Store::fixture(&dir.0, "fixture");
        let now = now_unix_secs();
        let stop = CancellationToken::new();
        issue(&store, &identity(), now).expect("oldest");
        let oldest = current(&store).active.slot;
        issue(&store, &identity(), now + 1).expect("prior");
        let expired = current(&store).active.slot;
        let key = store.slot_path(oldest, "key");
        let saved = dir.0.join("retained");
        fs::rename(&key, &saved).expect("preserve oldest");
        fs::create_dir(&key).expect("block one retirement");
        issue(&store, &identity(), now + 2).expect("current");
        let active = current(&store).active.id;
        let deadline = now + 2 + RETENTION_SECS;
        FAIL_ONCE.set(Some(operation));
        let snapshot = store
            .reconcile(deadline, &stop)
            .expect("current still usable");
        assert_eq!(snapshot.epoch, Some(active));
        assert_eq!(FAIL_ONCE.get(), None, "second slot was not attempted");
        let head = current(&store);
        assert_eq!(head.retired, [oldest, expired]);
        assert!(matches!(
            store.staging_slot(Some(&head)),
            Err(Fault::RetirementPending)
        ));
        let next = Store::fixture(&dir.0, "fixture");
        let lease = next
            .acquire(deadline + 1, &stop)
            .expect("finish the second retirement");
        let updated = current(&next);
        assert_eq!(updated.retired, [oldest]);
        assert_eq!(next.staging_slot(Some(&updated)), Ok(expired));
        let candidate = identity();
        lease
            .commit(
                &candidate.cert,
                &candidate.key,
                &candidate.meta,
                deadline + 1,
                &stop,
            )
            .expect("reuse only the confirmed slot");
        drop(lease);
        let after = current(&next);
        assert_eq!(after.active.slot, expired);
        assert_eq!(after.retired, [oldest]);
        assert_eq!(after.previous.as_ref().map(|item| item.id), Some(active));
        assert!(key.is_dir());
        fs::remove_dir(&key).expect("remove synthetic block");
        fs::rename(&saved, &key).expect("restore original");
        next.reconcile(deadline + 2, &stop)
            .expect("finish retirement");
        assert_eq!(current(&next).retired, Vec::<Slot>::new());
        assert!(!key.try_exists().expect("old object removed"));
    }
}

#[test]
fn an_older_retirement_cannot_restore_a_standby_after_an_uncertain_expiry_rename() {
    let dir = TestDirectory::new("retirement-after-rename");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    issue(&store, &identity(), now).expect("first generation");
    let oldest = current(&store).active.slot;
    issue(&store, &identity(), now + 1).expect("second generation");
    let standby = current(&store).active.slot;
    let path = store.slot_path(standby, "key");
    // Leave an older slot on the worklist so its cleanup needs a separate
    // write of the same selection after standby expiry.
    FAIL_ONCE.set(Some(Operation::ClearRetirement));
    issue(&store, &identity(), now + 2).expect("current generation");
    assert_eq!(FAIL_ONCE.get(), None);
    let active = current(&store);
    assert_eq!(active.retired, [oldest]);
    assert_eq!(active.previous.as_ref().map(|p| p.slot), Some(standby));
    let expiry = active.activated_at.expect("activation") + RETENTION_SECS;
    let reached = Store::interrupt_next_index_sync();
    let seen = store
        .reconcile(expiry, &stop)
        .expect("keep serving the selected generation");
    reached();
    assert_eq!(seen.epoch, Some(active.active.id));
    let observed = current(&store);
    println!(
        "expiry_renamed=true older_pending=true restored={}",
        observed.previous.is_some()
    );
    assert!(
        observed.previous.is_none(),
        "a stale retirement list reinstated the expired standby"
    );
    assert_eq!(observed.retired, [oldest, standby]);
    assert!(path.try_exists().expect("material pending confirmation"));
    let fresh = Store::fixture(&dir.0, "fixture");
    fresh
        .reconcile(now + 3, &stop)
        .expect("resume after a clock correction");
    let recovered = current(&fresh);
    assert!(recovered.previous.is_none());
    assert_eq!(recovered.retired, Vec::<Slot>::new());
    assert!(!path.try_exists().expect("retirement confirmed"));
    assert_eq!(recovered.active.id, active.active.id);
}
