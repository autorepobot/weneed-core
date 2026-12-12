// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use std::sync::Arc;
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

use crate::hooks::{PlatformCancellation, PlatformCancellationSet};
use crate::ntp_clock::NtpClock;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use crate::quic_memory_budget::QuicMemoryBudget;

#[tokio::test(flavor = "current_thread")]
async fn cancellation_set_triggers_when_any_member_cancels() {
    let primary = CancellationToken::new();
    let secondary = CancellationToken::new();
    let set = PlatformCancellationSet::from_tokens([primary.clone(), secondary.clone()]);
    assert!(!set.is_cancelled());
    assert!(!set.first().is_cancelled());

    let set_clone = set.clone();
    let waiter = tokio::spawn(async move {
        set_clone.cancelled().await;
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());

    secondary.cancel();
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter should complete promptly")
        .expect("waiter task should not panic");
    assert!(set.is_cancelled());
    assert!(!primary.is_cancelled());
}

#[test]
fn cancellation_set_single_tracks_primary_token() {
    let token = CancellationToken::new();
    let set = PlatformCancellationSet::single(token.clone());
    assert!(!set.is_cancelled());
    set.first().cancel();
    assert!(token.is_cancelled());
    assert!(set.is_cancelled());
}

#[test]
fn ntp_clock_applies_offset_and_resets_when_disabled() {
    let clock = NtpClock::new(true);
    let baseline = clock.now_unix_ms();
    clock.apply_sample(120_000, baseline, 15);
    let snap = clock.snapshot();
    assert!(snap.enabled);
    assert!(snap.synced);
    assert_eq!(snap.offset_ms, 120_000);
    assert_eq!(snap.last_rtt_ms, Some(15));
    assert_eq!(snap.sync_count, 1);
    assert!(clock.now_unix_ms() >= baseline + 115_000);

    clock.set_enabled(false);
    let disabled = clock.snapshot();
    assert!(!disabled.enabled);
    assert!(!disabled.synced);
    assert_eq!(disabled.offset_ms, 0);
    assert_eq!(disabled.last_sync_unix_ms, None);
    assert_eq!(disabled.last_rtt_ms, None);
}

#[test]
fn ntp_clock_copy_state_from_transfers_synced_offset_only_when_enabled() {
    let prev = NtpClock::new(true);
    prev.apply_sample(-45_000, 1_700_000_000_000, 22);
    prev.record_failure();
    assert_eq!(prev.snapshot().failure_count, 1);

    let disabled_next = NtpClock::new(false);
    disabled_next.copy_state_from(&prev);
    assert!(!disabled_next.snapshot().synced);

    let enabled_next = NtpClock::new(true);
    enabled_next.copy_state_from(&prev);
    let snap = enabled_next.snapshot();
    assert!(snap.synced);
    assert_eq!(snap.offset_ms, -45_000);
    assert_eq!(snap.last_sync_unix_ms, Some(1_700_000_000_000));
    assert_eq!(snap.last_rtt_ms, Some(22));
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[test]
fn quic_memory_budget_enforces_limit_and_releases_on_drop() {
    let budget: Arc<QuicMemoryBudget> = QuicMemoryBudget::new(1024);
    assert_eq!(budget.limit_bytes(), 1024);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(QuicMemoryBudget::connection_cost(0, 0), 1);
    assert_eq!(QuicMemoryBudget::connection_cost(256, 512), 768);

    let first = budget.try_reserve(768).expect("within limit");
    assert_eq!(budget.used_bytes(), 768);
    assert!(budget.try_reserve(512).is_none());

    let second = budget.try_reserve(256).expect("fits exact remainder");
    assert_eq!(budget.used_bytes(), 1024);
    assert!(budget.try_reserve(1).is_none());

    drop(first);
    assert_eq!(budget.used_bytes(), 256);
    drop(second);
    assert_eq!(budget.used_bytes(), 0);
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[test]
fn quic_memory_budget_zero_limit_tracks_unbounded_usage() {
    let budget = QuicMemoryBudget::new(0);
    let g1 = budget.try_reserve(1_000_000).expect("unbounded");
    let g2 = budget.try_reserve(0).expect("min cost 1");
    assert_eq!(budget.used_bytes(), 1_000_001);
    budget.set_limit_bytes(500);
    assert!(budget.try_reserve(1).is_none());
    drop(g1);
    drop(g2);
    assert_eq!(budget.used_bytes(), 0);
}
