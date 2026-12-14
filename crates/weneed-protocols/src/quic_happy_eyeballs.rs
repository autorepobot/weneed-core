// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Staggered Happy Eyeballs coordinator for QUIC proxy outbounds (`VLESS-QUIC`,
//! `XHTTP-H3`, `Hysteria 2`, `TUIC`).
//!
//! Enforces:
//! - RFC 8305 family-interleaved candidates capped at 4.
//! - Immediate 0ms advance on local route / address-family unreachability.
//! - 300ms staggered launch interval while silently waiting, capped at 2 concurrent
//!   in-flight attempts.
//! - Deterministic cancellation and full resource teardown of losing attempts before
//!   returning the winning handshake (zero socket / driver / `QuicMemoryBudget` leak).
//! - Graceful degradation to serial mode when a staggered concurrent attempt hits
//!   `QuicMemoryLimit` (or local socket/capacity limit), preserving the active first
//!   dial and retrying the deferred candidate serially if the first dial fails.

#![cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

/// Default stagger interval before launching the next candidate while silently waiting.
pub const QUIC_HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(300);

/// Default maximum number of concurrent in-flight QUIC dial attempts.
pub const QUIC_HAPPY_EYEBALLS_MAX_CONCURRENT: usize = 2;

/// Default maximum number of interleaved candidates attempted per dial.
pub const QUIC_HAPPY_EYEBALLS_MAX_CANDIDATES: usize = crate::dial_failover::MAX_FAILOVER_CANDIDATES;

/// Tuning parameters for [`race_quic_candidates`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicHappyEyeballsPolicy {
    pub stagger: Duration,
    pub max_concurrent: usize,
    pub max_candidates: usize,
}

impl Default for QuicHappyEyeballsPolicy {
    fn default() -> Self {
        Self {
            stagger: QUIC_HAPPY_EYEBALLS_STAGGER,
            max_concurrent: QUIC_HAPPY_EYEBALLS_MAX_CONCURRENT,
            max_candidates: QUIC_HAPPY_EYEBALLS_MAX_CANDIDATES,
        }
    }
}

/// Classification of an individual QUIC candidate dial failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicAttemptFailureClass {
    /// Outer cancellation, shutdown, or overall deadline expiry: terminate race immediately.
    Fatal,
    /// Local QUIC memory or connection capacity limit hit on a staggered concurrent probe.
    /// If another attempt is still in flight, preserve it, re-queue this candidate at the
    /// front, and degrade to serial mode (`max_concurrent = 1`).
    MemoryLimit,
    /// Local route, interface, bind-source, or address-family unreachability: advance at 0ms.
    LocalUnreachable,
    /// Remote or per-candidate handshake failure: frees slot and continues failover.
    CandidateFailed,
}

/// Terminal error returned when [`race_quic_candidates`] yields no winning connection.
#[derive(Debug, Eq, PartialEq)]
pub enum QuicRaceError<E> {
    Cancelled,
    Deadline,
    NoCandidates,
    Attempt(E),
}

struct InFlight<'a, C, W, E> {
    candidate: C,
    attempt_cancel: CancellationToken,
    future: Pin<Box<dyn Future<Output = Result<W, E>> + Send + 'a>>,
}

struct ActiveAttempts<'a, C, W, E> {
    entries: Vec<InFlight<'a, C, W, E>>,
}

impl<'a, C, W, E> ActiveAttempts<'a, C, W, E> {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn push(&mut self, entry: InFlight<'a, C, W, E>) {
        self.entries.push(entry);
    }

    fn cancel_all(&self) {
        for entry in &self.entries {
            entry.attempt_cancel.cancel();
        }
    }
}

impl<C, W, E> Drop for ActiveAttempts<'_, C, W, E> {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

async fn poll_any_in_flight<C, W, E>(
    active: &mut ActiveAttempts<'_, C, W, E>,
) -> Option<(C, Result<W, E>)> {
    if active.is_empty() {
        return None;
    }
    std::future::poll_fn(|cx| {
        for idx in 0..active.entries.len() {
            if let Some(entry) = active.entries.get_mut(idx)
                && let Poll::Ready(result) = entry.future.as_mut().poll(cx)
            {
                let finished = active.entries.swap_remove(idx);
                return Poll::Ready(Some((finished.candidate, result)));
            }
        }
        Poll::Pending
    })
    .await
}

async fn drain_all<'a, C, W, E, CleanupFn, CleanupFut>(
    active: &mut ActiveAttempts<'a, C, W, E>,
    cleanup_extra_winner: &mut CleanupFn,
) where
    CleanupFn: FnMut(W) -> CleanupFut,
    CleanupFut: Future<Output = ()> + Send + 'a,
{
    active.cancel_all();
    while let Some((_, outcome)) = poll_any_in_flight(active).await {
        if let Ok(extra_winner) = outcome {
            cleanup_extra_winner(extra_winner).await;
        }
    }
}

/// Races ordered QUIC dial candidates according to `policy`.
///
/// The `dial` callback receives `(candidate, attempt_cancel, is_staggered_concurrent)`:
/// - `attempt_cancel` is cancelled as soon as another candidate wins or the outer race
///   terminates; each attempt must observe `attempt_cancel` and deterministically tear down
///   its UDP socket, Quinn drivers, and `QuicMemoryGuard` before returning.
/// - `is_staggered_concurrent` is `true` iff at least one earlier attempt is currently in
///   flight, allowing callers to reserve memory non-destructively (e.g. without recording a
///   terminal rejection) so hitting `QuicMemoryLimit` degrades cleanly to serial mode.
///
/// # Errors
///
/// Returns [`QuicRaceError`] on outer cancellation, deadline expiry, empty candidate input,
/// or when every candidate attempt fails.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "QUIC Happy Eyeballs coordinator explicitly takes ordered candidates, policy, lifetime tokens, dialer, classifier, and extra-winner cleanup"
)]
pub async fn race_quic_candidates<'a, C, W, E, DialFn, DialFut, ClassifyFn, CleanupFn, CleanupFut>(
    mut candidates: Vec<C>,
    policy: QuicHappyEyeballsPolicy,
    deadline: Instant,
    cancel: &CancellationToken,
    stop: &CancellationToken,
    mut dial: DialFn,
    classify: ClassifyFn,
    mut cleanup_extra_winner: CleanupFn,
) -> Result<W, QuicRaceError<E>>
where
    C: Clone + 'a,
    DialFn: FnMut(C, CancellationToken, bool) -> DialFut,
    DialFut: Future<Output = Result<W, E>> + Send + 'a,
    ClassifyFn: Fn(&E) -> QuicAttemptFailureClass,
    CleanupFn: FnMut(W) -> CleanupFut,
    CleanupFut: Future<Output = ()> + Send + 'a,
{
    if stop.is_cancelled() || cancel.is_cancelled() {
        return Err(QuicRaceError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(QuicRaceError::Deadline);
    }
    let max_candidates = policy.max_candidates.max(1);
    candidates.truncate(max_candidates);
    if candidates.is_empty() {
        return Err(QuicRaceError::NoCandidates);
    }

    let mut effective_max_concurrent = policy.max_concurrent.max(1);
    let mut pending: VecDeque<C> = candidates.into();
    let mut active = ActiveAttempts::with_capacity(effective_max_concurrent);
    let mut last_error: Option<E> = None;
    let mut next_stagger_at: Option<Instant> = None;

    loop {
        if active.is_empty() {
            if stop.is_cancelled() || cancel.is_cancelled() {
                return Err(QuicRaceError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(QuicRaceError::Deadline);
            }
            let Some(candidate) = pending.pop_front() else {
                break;
            };
            let attempt_cancel = CancellationToken::new();
            let future = Box::pin(dial(candidate.clone(), attempt_cancel.clone(), false));
            active.push(InFlight {
                candidate,
                attempt_cancel,
                future,
            });
            next_stagger_at = (!pending.is_empty() && active.len() < effective_max_concurrent)
                .then(|| Instant::now() + policy.stagger);
        }

        let stagger_target =
            next_stagger_at.filter(|_| !pending.is_empty() && active.len() < effective_max_concurrent);

        let stagger_sleep = async {
            if let Some(at) = stagger_target {
                tokio::time::sleep_until(at.into()).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            biased;
            () = stop.cancelled() => {
                drain_all(&mut active, &mut cleanup_extra_winner).await;
                return Err(QuicRaceError::Cancelled);
            }
            () = cancel.cancelled() => {
                drain_all(&mut active, &mut cleanup_extra_winner).await;
                return Err(QuicRaceError::Cancelled);
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                drain_all(&mut active, &mut cleanup_extra_winner).await;
                return Err(QuicRaceError::Deadline);
            }
            Some((candidate, outcome)) = poll_any_in_flight(&mut active) => {
                match outcome {
                    Ok(winner) => {
                        drain_all(&mut active, &mut cleanup_extra_winner).await;
                        return Ok(winner);
                    }
                    Err(err) => match classify(&err) {
                        QuicAttemptFailureClass::Fatal => {
                            drain_all(&mut active, &mut cleanup_extra_winner).await;
                            return Err(QuicRaceError::Attempt(err));
                        }
                        QuicAttemptFailureClass::MemoryLimit => {
                            if active.is_empty() {
                                return Err(QuicRaceError::Attempt(err));
                            }
                            // Preserve the active attempt and degrade to serial mode;
                            // keep this candidate at the front so it runs next if the
                            // active attempt fails and releases its memory reservation.
                            pending.push_front(candidate);
                            effective_max_concurrent = 1;
                            next_stagger_at = None;
                        }
                        QuicAttemptFailureClass::LocalUnreachable => {
                            last_error = Some(err);
                            if active.len() < effective_max_concurrent
                                && let Some(next_candidate) = pending.pop_front()
                            {
                                let is_staggered = !active.is_empty();
                                let attempt_cancel = CancellationToken::new();
                                let future = Box::pin(dial(
                                    next_candidate.clone(),
                                    attempt_cancel.clone(),
                                    is_staggered,
                                ));
                                active.push(InFlight {
                                    candidate: next_candidate,
                                    attempt_cancel,
                                    future,
                                });
                                next_stagger_at = (!pending.is_empty()
                                    && active.len() < effective_max_concurrent)
                                    .then(|| Instant::now() + policy.stagger);
                            }
                        }
                        QuicAttemptFailureClass::CandidateFailed => {
                            last_error = Some(err);
                            if active.is_empty() {
                                next_stagger_at = None;
                            } else if !pending.is_empty()
                                && active.len() < effective_max_concurrent
                                && next_stagger_at.is_none()
                            {
                                next_stagger_at = Some(Instant::now() + policy.stagger);
                            }
                        }
                    },
                }
            }
            () = stagger_sleep => {
                next_stagger_at = None;
                if active.len() < effective_max_concurrent
                    && let Some(next_candidate) = pending.pop_front()
                {
                    let is_staggered = !active.is_empty();
                    let attempt_cancel = CancellationToken::new();
                    let future = Box::pin(dial(
                        next_candidate.clone(),
                        attempt_cancel.clone(),
                        is_staggered,
                    ));
                    active.push(InFlight {
                        candidate: next_candidate,
                        attempt_cancel,
                        future,
                    });
                    next_stagger_at = (!pending.is_empty()
                        && active.len() < effective_max_concurrent)
                        .then(|| Instant::now() + policy.stagger);
                }
            }
        }
    }

    match last_error {
        Some(err) => Err(QuicRaceError::Attempt(err)),
        None => Err(QuicRaceError::NoCandidates),
    }
}

/// Classifies a [`crate::vless_raw_state::VlessRawFailure`] for QUIC Happy Eyeballs racing.
#[must_use]
pub const fn classify_vless_quic_failure(
    failure: &crate::vless_raw_state::VlessRawFailure,
) -> QuicAttemptFailureClass {
    use crate::PlatformNetworkError;
    use crate::vless_raw_state::VlessRawFailureKind as Kind;

    match failure.kind {
        Kind::Cancelled | Kind::Platform(PlatformNetworkError::Cancelled) => {
            QuicAttemptFailureClass::Fatal
        }
        Kind::Platform(
            PlatformNetworkError::QuicMemoryLimit | PlatformNetworkError::OutboundSocketLimit,
        )
        | Kind::Io(std::io::ErrorKind::WouldBlock) => QuicAttemptFailureClass::MemoryLimit,
        _ if crate::dial_failover::is_local_unreachable_vless_failure(failure) => {
            QuicAttemptFailureClass::LocalUnreachable
        }
        _ => QuicAttemptFailureClass::CandidateFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic_shared::QuicMemoryBudget;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::{Notify, oneshot};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum MockErr {
        Unreachable,
        MemoryLimit,
        HandshakeFailed,
        Cancelled,
    }

    fn classify_mock(err: MockErr) -> QuicAttemptFailureClass {
        match err {
            MockErr::Unreachable => QuicAttemptFailureClass::LocalUnreachable,
            MockErr::MemoryLimit => QuicAttemptFailureClass::MemoryLimit,
            MockErr::HandshakeFailed => QuicAttemptFailureClass::CandidateFailed,
            MockErr::Cancelled => QuicAttemptFailureClass::Fatal,
        }
    }

    #[tokio::test]
    async fn immediate_advance_on_local_unreachable_does_not_wait_for_stagger() {
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let order = Arc::new(Mutex::new(Vec::new()));
        let policy = QuicHappyEyeballsPolicy {
            stagger: Duration::from_secs(30),
            max_concurrent: 2,
            max_candidates: 4,
        };

        let started = Instant::now();
        let order_c = Arc::clone(&order);
        let winner = race_quic_candidates(
            vec![0usize, 1, 2, 3, 4],
            policy,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            &stop,
            move |cand, _attempt_cancel, _staggered| {
                let order = Arc::clone(&order_c);
                async move {
                    order.lock().expect("order lock").push(cand);
                    if cand == 0 {
                        Err(MockErr::Unreachable)
                    } else {
                        Ok(cand)
                    }
                }
            },
            |err| classify_mock(*err),
            |_| async {},
        )
        .await
        .expect("second candidate should win immediately");

        assert_eq!(winner, 1);
        assert_eq!(*order.lock().expect("order lock"), vec![0, 1]);
        // Must clearly distinguish 0ms advance from the 30s stagger timer.
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "expected immediate 0ms advance without waiting for 30s stagger"
        );
    }

    #[tokio::test]
    async fn staggered_launch_cancels_loser_and_releases_quic_memory_budget_deterministically() {
        let budget = QuicMemoryBudget::new(20);
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let loser_cleaned = Arc::new(AtomicUsize::new(0));

        let policy = QuicHappyEyeballsPolicy {
            stagger: Duration::from_millis(40),
            max_concurrent: 2,
            max_candidates: 4,
        };

        let budget_c = Arc::clone(&budget);
        let in_flight_c = Arc::clone(&in_flight);
        let peak_c = Arc::clone(&peak_in_flight);
        let loser_cleaned_c = Arc::clone(&loser_cleaned);

        let (winner_id, winner_guard) = race_quic_candidates(
            vec![0usize, 1, 2, 3],
            policy,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            &stop,
            move |cand, attempt_cancel, _staggered| {
                let budget = Arc::clone(&budget_c);
                let in_flight = Arc::clone(&in_flight_c);
                let peak = Arc::clone(&peak_c);
                let loser_cleaned = Arc::clone(&loser_cleaned_c);
                async move {
                    let guard = budget.try_reserve(10).ok_or(MockErr::MemoryLimit)?;
                    let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    if cand == 0 {
                        // Silently stall until cancelled by winner.
                        attempt_cancel.cancelled().await;
                        in_flight.fetch_sub(1, Ordering::AcqRel);
                        drop(guard);
                        loser_cleaned.fetch_add(1, Ordering::AcqRel);
                        return Err(MockErr::Cancelled);
                    }
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    Ok((cand, guard))
                }
            },
            |err| classify_mock(*err),
            |(_cand, guard)| async move {
                drop(guard);
            },
        )
        .await
        .expect("second staggered candidate should win");

        assert_eq!(winner_id, 1);
        assert_eq!(peak_in_flight.load(Ordering::Acquire), 2);
        assert_eq!(loser_cleaned.load(Ordering::Acquire), 1);
        // Only the winning reservation remains immediately upon return.
        assert_eq!(budget.used_bytes(), 10);
        drop(winner_guard);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[tokio::test]
    async fn memory_limit_on_second_attempt_degrades_to_serial_and_lets_first_succeed() {
        let budget = QuicMemoryBudget::new(10);
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let second_attempted = Arc::new(Notify::new());
        let second_attempts = Arc::new(AtomicUsize::new(0));
        let (release_first_tx, release_first_rx) = oneshot::channel::<()>();
        let release_first_rx = Arc::new(Mutex::new(Some(release_first_rx)));

        let policy = QuicHappyEyeballsPolicy {
            stagger: Duration::from_millis(20),
            max_concurrent: 2,
            max_candidates: 4,
        };

        let second_attempted_wait = Arc::clone(&second_attempted);
        let release_task = tokio::spawn(async move {
            second_attempted_wait.notified().await;
            let _ = release_first_tx.send(());
        });

        let budget_c = Arc::clone(&budget);
        let second_attempted_c = Arc::clone(&second_attempted);
        let second_attempts_c = Arc::clone(&second_attempts);
        let release_rx_c = Arc::clone(&release_first_rx);

        let (winner_id, winner_guard) = race_quic_candidates(
            vec![0usize, 1, 2],
            policy,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            &stop,
            move |cand, attempt_cancel, is_staggered| {
                let budget = Arc::clone(&budget_c);
                let second_attempted = Arc::clone(&second_attempted_c);
                let second_attempts = Arc::clone(&second_attempts_c);
                let release_rx = Arc::clone(&release_rx_c);
                async move {
                    if cand == 1 {
                        assert!(is_staggered);
                        second_attempts.fetch_add(1, Ordering::AcqRel);
                        let res = budget.try_reserve(10);
                        second_attempted.notify_one();
                        let guard = res.ok_or(MockErr::MemoryLimit)?;
                        return Ok((cand, guard));
                    }
                    let guard = budget.try_reserve(10).ok_or(MockErr::MemoryLimit)?;
                    let rx = release_rx.lock().expect("rx lock").take();
                    if let Some(rx) = rx {
                        tokio::select! {
                            biased;
                            () = attempt_cancel.cancelled() => {
                                drop(guard);
                                return Err(MockErr::Cancelled);
                            }
                            _ = rx => {}
                        }
                    }
                    Ok((cand, guard))
                }
            },
            |err| classify_mock(*err),
            |(_, guard)| async move { drop(guard) },
        )
        .await
        .expect("first attempt must survive memory-limit degradation and succeed");

        release_task.await.expect("release task joined");
        assert_eq!(winner_id, 0);
        assert_eq!(second_attempts.load(Ordering::Acquire), 1);
        assert_eq!(budget.used_bytes(), 10);
        drop(winner_guard);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[tokio::test]
    async fn memory_limit_degraded_to_serial_retries_second_candidate_after_first_fails() {
        let budget = QuicMemoryBudget::new(10);
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let second_hit_limit = Arc::new(Notify::new());
        let (fail_first_tx, fail_first_rx) = oneshot::channel::<()>();
        let fail_first_rx = Arc::new(Mutex::new(Some(fail_first_rx)));
        let second_attempts = Arc::new(AtomicUsize::new(0));

        let policy = QuicHappyEyeballsPolicy {
            stagger: Duration::from_millis(20),
            max_concurrent: 2,
            max_candidates: 4,
        };

        let waiter = Arc::clone(&second_hit_limit);
        let trigger = tokio::spawn(async move {
            waiter.notified().await;
            let _ = fail_first_tx.send(());
        });

        let budget_c = Arc::clone(&budget);
        let second_hit_c = Arc::clone(&second_hit_limit);
        let fail_rx_c = Arc::clone(&fail_first_rx);
        let second_attempts_c = Arc::clone(&second_attempts);

        let (winner_id, winner_guard) = race_quic_candidates(
            vec![0usize, 1, 2],
            policy,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            &stop,
            move |cand, _attempt_cancel, is_staggered| {
                let budget = Arc::clone(&budget_c);
                let second_hit = Arc::clone(&second_hit_c);
                let fail_rx = Arc::clone(&fail_rx_c);
                let second_attempts = Arc::clone(&second_attempts_c);
                async move {
                    if cand == 0 {
                        let guard = budget.try_reserve(10).ok_or(MockErr::MemoryLimit)?;
                        let rx = fail_rx.lock().expect("rx lock").take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        drop(guard);
                        return Err(MockErr::HandshakeFailed);
                    }
                    if cand == 1 {
                        let attempt_num = second_attempts.fetch_add(1, Ordering::AcqRel) + 1;
                        let Some(guard) = budget.try_reserve(10) else {
                            assert!(is_staggered, "first probe of cand 1 must be staggered");
                            second_hit.notify_one();
                            return Err(MockErr::MemoryLimit);
                        };
                        assert_eq!(attempt_num, 2, "cand 1 must succeed on serial retry");
                        assert!(!is_staggered, "retry after cand 0 failed must be serial");
                        return Ok((cand, guard));
                    }
                    unreachable!("candidate 2 should not be needed when candidate 1 wins");
                }
            },
            |err| classify_mock(*err),
            |(_, guard)| async move { drop(guard) },
        )
        .await
        .expect("second candidate should win serially after first releases memory");

        trigger.await.expect("trigger joined");
        assert_eq!(winner_id, 1);
        assert_eq!(second_attempts.load(Ordering::Acquire), 2);
        assert_eq!(budget.used_bytes(), 10);
        drop(winner_guard);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[tokio::test]
    async fn max_candidates_cap_is_enforced_at_four() {
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let tried = Arc::new(Mutex::new(Vec::new()));
        let tried_c = Arc::clone(&tried);

        let err = race_quic_candidates(
            vec![0usize, 1, 2, 3, 4, 5],
            QuicHappyEyeballsPolicy {
                stagger: Duration::from_millis(5),
                max_concurrent: 2,
                max_candidates: 4,
            },
            Instant::now() + Duration::from_secs(10),
            &cancel,
            &stop,
            move |cand, _, _| {
                let tried = Arc::clone(&tried_c);
                async move {
                    tried.lock().expect("tried lock").push(cand);
                    Err::<(), MockErr>(MockErr::Unreachable)
                }
            },
            |err| classify_mock(*err),
            |()| async {},
        )
        .await
        .expect_err("all 4 capped candidates fail");

        assert_eq!(err, QuicRaceError::Attempt(MockErr::Unreachable));
        assert_eq!(*tried.lock().expect("tried lock"), vec![0, 1, 2, 3]);
    }
}
