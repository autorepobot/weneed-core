// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A nested startup error must preserve the earliest time and the strongest failure.
use super::*;

#[test]
fn nested_receipts_cover_every_failure_pair_without_retrying_the_outer_owner() {
    use SystemTunRollbackOutcome::{Complete, Incomplete, Panicked};
    let first = Instant::now();
    let next = first + std::time::Duration::from_secs(10);
    for (inner, outer, expected) in [
        (Complete, Complete, Complete),
        (Complete, Incomplete, Incomplete),
        (Complete, Panicked, Panicked),
        (Incomplete, Complete, Incomplete),
        (Incomplete, Incomplete, Incomplete),
        (Incomplete, Panicked, Panicked),
        (Panicked, Complete, Panicked),
        (Panicked, Incomplete, Panicked),
        (Panicked, Panicked, Panicked),
    ] {
        let early = SystemTunRollback {
            started_at: first,
            outcome: inner,
        };
        let late = SystemTunRollback {
            started_at: next,
            outcome: outer,
        };
        let merged = SystemTunRollback {
            started_at: first,
            outcome: expected,
        };
        assert_eq!(early.combine(late), merged);
        assert_eq!(late.combine(early), merged);
        for cancelled in [false, true] {
            let kind = io::ErrorKind::Interrupted;
            let primary = io::Error::new(kind, "injected primary failure");
            let inner_error = early.attach(
                primary,
                (inner != Complete).then(|| io::Error::other("cleanup")),
            );
            let mut calls = 0;
            let failure = SystemTunStartFailure::roll_back_io(&inner_error, cancelled, || {
                calls += 1;
                match outer {
                    Complete => Ok(()),
                    Incomplete => Err(SystemTunShutdownError),
                    Panicked => panic!("injected outer rollback panic"),
                }
            });
            assert_eq!(calls, 1);
            assert_eq!(failure.rollback, Some(merged));
            let cause = if cancelled {
                SystemTunStartError::Cancelled
            } else {
                SystemTunStartError::Io { kind }
            };
            assert_eq!(failure.cause, cause);
        }
    }
}

#[test]
fn an_unrelated_io_error_does_not_forge_a_cleanup_outcome() {
    let misleading = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "TUN startup rollback was not clean (monitor.worker_panicked)",
    );
    let failure = SystemTunStartFailure::roll_back_io(&misleading, true, || Ok(()));
    assert_eq!(
        failure.cause,
        SystemTunStartError::Io {
            kind: io::ErrorKind::PermissionDenied
        }
    );
    assert_eq!(
        failure.rollback.expect("outer receipt").outcome,
        SystemTunRollbackOutcome::Complete
    );
}

#[test]
fn only_typed_primary_cancellation_can_precede_the_outer_token() {
    let kind = io::ErrorKind::Interrupted;
    let interrupted = SystemTunStartError::Io { kind };
    let cancelled = SystemTunStartError::Cancelled;
    let receipt = SystemTunRollback {
        started_at: Instant::now(),
        outcome: SystemTunRollbackOutcome::Incomplete,
    };
    for (primary, expected) in [
        (io::Error::new(kind, cancelled), cancelled),
        (io::Error::new(kind, cancelled.to_string()), interrupted),
        (io::Error::new(kind, interrupted), interrupted),
        (io::Error::from(kind), interrupted),
    ] {
        let error = receipt.attach(primary, Some(io::Error::new(kind, cancelled)));
        let error = receipt.attach(error, None);
        let failure = SystemTunStartFailure::roll_back_io(&error, false, || Ok(()));
        assert_eq!(failure.cause, expected);
        assert_eq!(failure.rollback, Some(receipt));
    }
}
