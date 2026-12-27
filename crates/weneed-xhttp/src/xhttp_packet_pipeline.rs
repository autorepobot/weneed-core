// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session-owned capacity and failure publication for native packet-up POSTs.

use std::collections::VecDeque;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use tokio::time::Instant;
use weneed_config_adapter::Int32Range;
use weneed_reality_server_flight::CancellationToken;

use crate::xhttp_packet_request::{SystemPacketRequestRandom, sample_post_interval};

#[derive(Clone, Copy)]
pub enum Direction {
    Read,
    Write,
}

pub struct PacketFlights {
    limit: NonZeroUsize,
    handoffs: AtomicU64,
    state: Mutex<State>,
    cancellation: CancellationToken,
}

#[derive(Default)]
struct State {
    // Completed requests release their HTTP resources immediately, but a
    // hole must not move the sequence window past the oldest pending POST.
    // Keep one flag per issued position, never a payload or a transport.
    completed: VecDeque<bool>,
    oldest: usize,
    active: usize,
    failure: Option<Arc<io::Error>>,
    read_waiter: Option<Waker>,
    write_waiter: Option<Waker>,
}

impl PacketFlights {
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            handoffs: AtomicU64::new(0),
            state: Mutex::new(State::default()),
            cancellation: CancellationToken::new(),
        })
    }

    /// Local HTTP request handoffs. A retry of the same logical POST counts once.
    #[must_use]
    pub fn handoffs(&self) -> u64 {
        self.handoffs.load(Ordering::Acquire)
    }

    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn observe(&self, direction: Direction, cx: &Context<'_>) -> io::Result<()> {
        let mut state = self.lock();
        state.check()?;
        let waiter = match direction {
            Direction::Read => &mut state.read_waiter,
            Direction::Write => &mut state.write_waiter,
        };
        register(waiter, cx.waker());
        Ok(())
    }

    pub fn reserve(self: &Arc<Self>, cx: &Context<'_>) -> Poll<io::Result<PacketFlight>> {
        let mut state = self.lock();
        state.check()?;
        register(&mut state.write_waiter, cx.waker());
        if state.completed.len() >= self.limit.get() {
            return Poll::Pending;
        }
        state.completed.try_reserve(1).map_err(io::Error::other)?;
        // Local queue positions are independent of the u64 wire sequence.
        // The bounded live range stays unique across a machine-word wrap.
        let position = state.oldest.wrapping_add(state.completed.len());
        state.completed.push_back(false);
        state.active += 1;
        Poll::Ready(Ok(PacketFlight { owner: Arc::clone(self), position, handed_off: false }))
    }

    pub fn drained(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        state.check()?;
        if state.active == 0 {
            Poll::Ready(Ok(()))
        } else {
            register(&mut state.write_waiter, cx.waker());
            Poll::Pending
        }
    }

    pub fn fail(&self, error: io::Error) -> io::Error {
        let error = Arc::new(error);
        let (read, write) = {
            let mut state = self.lock();
            if let Some(previous) = &state.failure {
                return io::Error::new(previous.kind(), Arc::clone(previous));
            }
            state.failure = Some(Arc::clone(&error));
            (state.read_waiter.take(), state.write_waiter.take())
        };
        self.cancellation.cancel();
        for waiter in [read, write].into_iter().flatten() {
            waiter.wake();
        }
        io::Error::new(error.kind(), error)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl State {
    fn complete(&mut self, position: usize) -> io::Result<Option<Waker>> {
        let offset = position.wrapping_sub(self.oldest);
        let Some(done @ false) = self.completed.get_mut(offset) else {
            return Err(io::Error::other("unknown packet completion"));
        };
        *done = true;
        self.active -= 1;
        if offset != 0 {
            return Ok(None);
        }
        let count = self.completed.iter().take_while(|&&done| done).count();
        self.completed.drain(..count);
        self.oldest = self.oldest.wrapping_add(count);
        Ok(self.write_waiter.take())
    }

    fn check(&self) -> io::Result<()> {
        match &self.failure {
            Some(error) => Err(io::Error::new(error.kind(), Arc::clone(error))),
            None => Ok(()),
        }
    }
}

fn register(waiter: &mut Option<Waker>, current: &Waker) {
    match waiter {
        Some(waiter) => waiter.clone_from(current),
        None => *waiter = Some(current.clone()),
    }
}

pub struct PacketFlight {
    owner: Arc<PacketFlights>,
    position: usize,
    handed_off: bool,
}

impl PacketFlight {
    /// Called at the transport's HTTP handoff, before any ambiguous write can escape.
    pub fn handoff(&mut self) {
        if !self.handed_off {
            self.handed_off = true;
            self.owner.handoffs.fetch_add(1, Ordering::Release);
        }
    }
}

impl Drop for PacketFlight {
    fn drop(&mut self) {
        let result = self.owner.lock().complete(self.position);
        match result {
            Ok(Some(waiter)) => waiter.wake(),
            Ok(None) => {}
            Err(error) => drop(self.owner.fail(error)),
        }
    }
}

pub struct PostPacing {
    interval: Int32Range,
    next: AsyncMutex<Option<Instant>>,
}

pub struct PostStart<'a> {
    next: AsyncMutexGuard<'a, Option<Instant>>,
    interval: Duration,
}

impl PostPacing {
    #[must_use]
    pub fn new(interval: Int32Range) -> Self {
        Self { interval, next: AsyncMutex::new(None) }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ready(&self) -> io::Result<PostStart<'_>> {
        let next = self.next.lock().await;
        // Keep the FIFO gate even with no spacing. Creating an expired
        // Sleep can still defer a ready request until the next timer tick.
        if let Some(when) = *next
            && when > Instant::now()
        {
            tokio::time::sleep_until(when).await;
        }
        let interval = sample_post_interval(self.interval, &mut SystemPacketRequestRandom::new())
            .map_err(io::Error::other)?;
        Ok(PostStart { next, interval })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ready_before(&self, deadline: Instant) -> io::Result<PostStart<'_>> {
        // A ready lock can win timeout_at even when the caller's deadline
        // has expired. A retry must not receive a new submission window.
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let start = tokio::time::timeout_at(deadline, self.ready())
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(start)
    }
}

impl PostStart<'_> {
    /// Set the next permissible HEADERS submission time and release the gate.
    pub fn submitted(mut self) {
        *self.next = (!self.interval.is_zero()).then(|| Instant::now() + self.interval);
    }
}

#[cfg(test)]
mod pacing_tests;

#[cfg(test)]
mod flight_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Notifications(AtomicUsize);
    impl Wake for Notifications {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn position_wrap_and_abandonment_do_not_strand_the_oldest_waiter() {
        let notices = Arc::<Notifications>::default();
        let wake = Waker::from(Arc::clone(&notices));
        let cx = Context::from_waker(&wake);
        let pool = PacketFlights::new(NonZeroUsize::new(2).expect("positive depth"));
        pool.lock().oldest = usize::MAX;
        let Poll::Ready(Ok(first)) = pool.reserve(&cx) else { panic!("first") };
        let Poll::Ready(Ok(next)) = pool.reserve(&cx) else { panic!("second") };
        assert!(pool.reserve(&cx).is_pending());
        drop(next);
        assert_eq!(notices.0.load(Ordering::Relaxed), 0);
        drop(first);
        assert_eq!(notices.0.load(Ordering::Relaxed), 1);
        assert_eq!(pool.lock().oldest, 1);
        assert_eq!(pool.handoffs(), 0);
        assert!(matches!(pool.drained(&cx), Poll::Ready(Ok(()))));
    }

    #[test]
    fn late_earlier_posts_bound_the_sequence_span_without_retaining_a_payload() {
        let notices = Arc::<Notifications>::default();
        let wake = Waker::from(Arc::clone(&notices));
        let cx = Context::from_waker(&wake);
        let pool = PacketFlights::new(NonZeroUsize::new(3).expect("positive depth"));
        let send = || {
            let Poll::Ready(Ok(mut entry)) = pool.reserve(&cx) else {
                panic!("expected space in the send window")
            };
            entry.handoff();
            entry
        };
        let first = send();
        let second = send();
        let third = send();
        assert!(pool.reserve(&cx).is_pending());
        drop(third);
        drop(second);
        assert_eq!(pool.lock().active, 1);
        assert!(pool.reserve(&cx).is_pending(), "the first response is still missing");
        assert!(pool.drained(&cx).is_pending());
        drop(first);
        let new = [send(), send(), send()];
        assert_eq!(pool.handoffs(), 6);
        drop(new);
        assert!(matches!(pool.drained(&cx), Poll::Ready(Ok(()))));
    }

    #[test]
    fn native_packet_capacity_wakes_once_and_peer_failure_precedes_later_cancellation() {
        let notices = Arc::<Notifications>::default();
        let wake = Waker::from(Arc::clone(&notices));
        let cx = Context::from_waker(&wake);
        let pool = PacketFlights::new(NonZeroUsize::new(2).unwrap());
        let other = PacketFlights::new(NonZeroUsize::MIN);
        let Poll::Ready(Ok(mut first)) = pool.reserve(&cx) else {
            panic!("first slot unavailable")
        };
        let Poll::Ready(Ok(mut sibling)) = pool.reserve(&cx) else {
            panic!("second slot unavailable")
        };
        assert!(pool.reserve(&cx).is_pending());
        first.handoff();
        first.handoff();
        assert_eq!(pool.handoffs(), 1);
        drop(first);
        assert_eq!(notices.0.load(Ordering::Relaxed), 1);
        let Poll::Ready(Ok(next)) = pool.reserve(&cx) else {
            panic!("released slot unavailable")
        };
        sibling.handoff();
        assert_eq!(pool.handoffs(), 2);
        assert!(pool.drained(&cx).is_pending());
        let err = pool.fail(io::Error::new(
            io::ErrorKind::InvalidData,
            weneed_transport_core::PacketSendError::BadStatus(503),
        ));
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(pool.cancellation().is_cancelled());
        assert_eq!(
            pool.fail(io::ErrorKind::Interrupted.into()).kind(),
            io::ErrorKind::InvalidData
        );
        for direction in [Direction::Read, Direction::Write] {
            let err = pool.observe(direction, &cx).unwrap_err();
            let first = err
                .get_ref()
                .unwrap()
                .downcast_ref::<Arc<io::Error>>()
                .unwrap();
            assert_eq!(
                first
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<weneed_transport_core::PacketSendError>(),
                Some(&weneed_transport_core::PacketSendError::BadStatus(503))
            );
        }
        assert!(matches!(pool.reserve(&cx), Poll::Ready(Err(_))));
        drop((sibling, next));
        assert_eq!(pool.lock().active, 0);
        assert!(matches!(pool.drained(&cx), Poll::Ready(Err(_))));
        assert!(!other.cancellation().is_cancelled());
        assert!(matches!(other.drained(&cx), Poll::Ready(Ok(()))));
    }
}
