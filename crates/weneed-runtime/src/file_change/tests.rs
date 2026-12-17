// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify consistency independently of file-system event availability.

use std::fs;

use super::{Check, Duration, FileStamp, Instant, ReadFailure, Schedule, VerificationBudget};
use crate::rule_set_runtime_tests::TempDirGuard;

#[test]
fn unchanged_metadata_never_disables_a_full_verification() {
    let dir = TempDirGuard::new("verification");
    let file = dir.path().join("rules");
    fs::write(&file, b"new data").expect("prepare image");
    let mut schedule = Schedule::polling(0, 1);
    // Model a filesystem that has returned an identical stat after a rewrite.
    schedule.previous = Some(FileStamp::at(&file, 32).expect("known stamp"));
    let mut budget = VerificationBudget::default();
    assert_eq!(
        schedule.read(&file, 32, Check::Metadata, true, &mut budget),
        Ok(None)
    );
    let now = Instant::now();
    assert_eq!(schedule.next(budget, now), Some(Check::Verify));
    let image = schedule
        .read(&file, 32, Check::Verify, true, &mut budget)
        .expect("force verification");
    assert_eq!(image.as_deref(), Some(&b"new data"[..]));
    let due = schedule.verify;
    assert!(due > now);
    assert_eq!(schedule.next(budget, due), Some(Check::Verify));
}

#[test]
fn reading_for_one_subscriber_does_not_advance_another_subscribers_deadline() {
    let dir = TempDirGuard::new("aliases");
    let file = dir.path().join("bundle");
    fs::write(&file, b"01234567").expect("local image");
    let mut shared = Schedule::polling(1, 2);
    let mut budget = VerificationBudget::default();
    let initial = shared.verify;
    assert_eq!(
        shared
            .read(&file, 8, Check::Requested, false, &mut budget)
            .expect("manual check")
            .as_deref(),
        Some(&b"01234567"[..])
    );
    assert_eq!(shared.verify, initial);
    assert!(shared.previous.is_none());
    assert_eq!(
        shared.read(&file, 7, Check::Requested, false, &mut budget),
        Err(ReadFailure::Oversized)
    );
    assert_eq!(shared.verify, initial);
    assert_eq!(shared.next(budget, initial), Some(Check::Verify));
}

#[test]
fn content_budget_staggers_large_reads_but_not_metadata_or_request_checks() {
    let mut schedule = Schedule::polling(0, 1);
    let start = Instant::now();
    schedule.poll = Some(start);
    let mut budget = VerificationBudget::default();
    budget.account(1024 * 1024, start);
    assert_eq!(schedule.next(budget, start), Some(Check::Metadata));
    schedule.poll = None;
    assert_eq!(schedule.next(budget, start), None);
    assert_eq!(
        schedule.next(budget, budget.ready(start)),
        Some(Check::Verify)
    );
    assert_eq!(
        schedule.next(budget, start + Duration::from_secs(5)),
        Some(Check::Verify)
    );
}
