// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_sync::sync::watch;

use crate::FlightError;

/// Cheap connection-scoped cancellation shared with dial/read/handshake code.
#[derive(Clone)]
pub struct CancellationToken(Arc<watch::Sender<bool>>);

impl fmt::Debug for CancellationToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CancellationToken")
            .field("is_cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    #[must_use]
    pub fn new() -> Self {
        let (sender, _receiver) = watch::channel(false);
        Self(Arc::new(sender))
    }

    pub fn cancel(&self) {
        self.0.send_if_modified(|cancelled| {
            if *cancelled {
                false
            } else {
                *cancelled = true;
                true
            }
        });
    }

    /// Atomically marks cancellation and runs bounded bookkeeping before wakeup.
    ///
    /// `first` is true only for the actual false-to-true token transition,
    /// including when another clone calls [`Self::cancel`]. The callback runs
    /// while the token value is locked: it must not access this token, block,
    /// or invoke user code. Any caller-held lock needed by awakened code must
    /// be released inside the callback. Receiver wakeups run after the token
    /// lock and the callback have both been released.
    ///
    /// # Panics
    /// Re-raises a callback panic after publishing cancellation and waking
    /// registered receivers; a bookkeeping failure cannot strand a waiter.
    #[doc(hidden)]
    pub fn cancel_with_before_notify<T>(&self, callback: impl FnOnce(bool) -> T) -> T {
        let mut outcome = None;
        self.0.send_if_modified(|cancelled| {
            let first = !*cancelled;
            *cancelled = true;
            outcome = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                move || callback(first),
            )));
            first
        });
        match outcome {
            Some(Ok(value)) => value,
            Some(Err(panic)) => std::panic::resume_unwind(panic),
            None => std::panic::resume_unwind(Box::new(
                "tokio watch::Sender::send_if_modified did not invoke callback",
            )),
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns whether both handles refer to the same cancellation authority.
    /// This observes identity only; it neither cancels nor subscribes.
    #[must_use]
    pub fn same_authority(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Completes when this token or any clone is cancelled.
    ///
    /// The returned future is wake-driven and cancellation safe, so many
    /// connections can share one token without periodic polling timers.
    pub async fn cancelled(&self) {
        let mut receiver = self.0.subscribe();
        while !*receiver.borrow_and_update() {
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

/// One absolute deadline is shared by target observation and the eventual
/// server adapter. Calling `remaining_at` never refreshes the budget.
#[derive(Clone, Debug)]
pub struct FlightLifetime {
    deadline: Instant,
    cancellation: CancellationToken,
}

impl FlightLifetime {
    #[must_use]
    pub fn new(deadline: Instant, cancellation: CancellationToken) -> Self {
        Self {
            deadline,
            cancellation,
        }
    }

    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// # Errors
    ///
    /// Returns [`FlightError::Cancelled`] after connection cancellation and
    /// [`FlightError::DeadlineExceeded`] at or beyond the absolute deadline.
    pub fn check_at(&self, now: Instant) -> Result<(), FlightError> {
        if self.cancellation.is_cancelled() {
            return Err(FlightError::Cancelled);
        }
        if now >= self.deadline {
            return Err(FlightError::DeadlineExceeded);
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns the same cancellation or deadline failures as [`Self::check_at`].
    pub fn remaining_at(&self, now: Instant) -> Result<Duration, FlightError> {
        self.check_at(now)?;
        Ok(self.deadline.duration_since(now))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use super::CancellationToken;

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn poll_cancelled(future: Pin<&mut impl Future<Output = ()>>, waker: &Waker) -> Poll<()> {
        future.poll(&mut Context::from_waker(waker))
    }

    #[test]
    fn cancellation_wakes_every_registered_clone() {
        let token = CancellationToken::new();
        let first_token = token.clone();
        let second_token = token.clone();
        let mut first = std::pin::pin!(first_token.cancelled());
        let mut second = std::pin::pin!(second_token.cancelled());
        let first_counter = Arc::new(WakeCounter::default());
        let second_counter = Arc::new(WakeCounter::default());
        let waker_one = Waker::from(Arc::clone(&first_counter));
        let waker_two = Waker::from(Arc::clone(&second_counter));

        assert!(poll_cancelled(first.as_mut(), &waker_one).is_pending());
        assert!(poll_cancelled(second.as_mut(), &waker_two).is_pending());
        assert_eq!(first_counter.0.load(Ordering::Relaxed), 0);
        assert_eq!(second_counter.0.load(Ordering::Relaxed), 0);

        token.cancel();
        assert!(first_counter.0.load(Ordering::Relaxed) >= 1);
        assert!(second_counter.0.load(Ordering::Relaxed) >= 1);
        assert!(poll_cancelled(first.as_mut(), &waker_one).is_ready());
        assert!(poll_cancelled(second.as_mut(), &waker_two).is_ready());
    }

    #[test]
    fn cancellation_observed_before_registration_is_immediately_ready() {
        let token = CancellationToken::new();
        token.cancel();
        let mut cancelled = std::pin::pin!(token.cancelled());
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(counter);

        assert!(poll_cancelled(cancelled.as_mut(), &waker).is_ready());
    }

    #[test]
    fn cancellation_bookkeeping_uses_the_atomic_transition_across_clones() {
        let token = CancellationToken::new();
        assert!(token.cancel_with_before_notify(|first| first));
        assert!(!token.clone().cancel_with_before_notify(|first| first));
        let external = CancellationToken::new();
        external.clone().cancel();
        assert!(!external.cancel_with_before_notify(|first| first));
    }

    #[test]
    fn cancellation_bookkeeping_panic_still_notifies_waiters() {
        let token = CancellationToken::new();
        let mut future = std::pin::pin!(token.cancelled());
        let counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(Arc::clone(&counter));
        assert!(poll_cancelled(future.as_mut(), &waker).is_pending());
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            token.cancel_with_before_notify(|first| {
                assert!(first);
                panic!("intentional bookkeeping failure");
            });
        }));
        assert!(failed.is_err());
        assert!(token.is_cancelled());
        assert!(counter.0.load(Ordering::Relaxed) > 0);
        assert!(poll_cancelled(future.as_mut(), &waker).is_ready());
    }
}
