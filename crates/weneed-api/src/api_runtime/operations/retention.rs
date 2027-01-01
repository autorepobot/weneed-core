// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The host holds this registry across handoffs. No device, historical manager,
//! credential, or abandoned waiter is retained by an operation record.
use super::state::{Decision, State};
use super::{
    Admission, AdmissionError, Answer, Identity, Limits, MatchTag, RETENTION, RequestDigest,
    Snapshot, Status, Subject,
};
use crate::event_bus::EventBus;
use aws_lc_rs::{hmac, rand::SystemRandom};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(in crate::api_runtime) struct Registry {
    state: Mutex<State>,
    key: Result<hmac::Key, aws_lc_rs::error::Unspecified>,
    events: Arc<EventBus>,
    changed: Notify,
    timers: AtomicUsize,
    scheduled: AtomicBool,
}

struct ListenerTimer<'a>(&'a AtomicUsize);

impl<'a> ListenerTimer<'a> {
    fn start(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }
}

impl Drop for ListenerTimer<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl crate::api_runtime::ApiControlBridge {
    /// The existing supervisor can maintain completed operations after the
    /// last management listener has gone away. Keep only the shared ledger.
    #[doc(hidden)]
    pub fn operation_wait_budget(&self) -> impl Fn(Duration) -> Duration + Send + Sync + use<> {
        let registry = Arc::clone(&self.operations);
        move |maximum| registry.dormant_wait(maximum, Instant::now)
    }
}

impl Registry {
    pub(in crate::api_runtime) fn new(events: &Arc<EventBus>) -> Arc<Self> {
        Self::with_limits(events, RETENTION)
    }

    pub(super) fn with_limits(events: &Arc<EventBus>, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::new(limits)),
            key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()),
            events: Arc::clone(events),
            changed: Notify::new(),
            timers: AtomicUsize::new(0),
            scheduled: AtomicBool::new(false),
        })
    }

    pub(in crate::api_runtime) fn publish_limits(
        &self,
        limits: weneed_config_adapter::ManagementOperationLimits,
        replacing: bool,
    ) {
        // Both retention periods are fixed. Trimming can only postpone the
        // next deadline, and the existing timer rechecks under the same lock.
        self.current()
            .update_limits(Limits::from_config(limits), replacing);
    }

    pub(super) fn dormant_wait(
        &self,
        maximum: Duration,
        clock: impl FnOnce() -> Instant,
    ) -> Duration {
        if !self.scheduled.load(Ordering::Acquire) || self.timers.load(Ordering::Acquire) != 0 {
            return maximum;
        }
        // Never let a busy API writer delay shutdown. A concurrent owner
        // can sweep too, and every lookup independently enforces expiry.
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
            Err(TryLockError::WouldBlock) => return maximum,
        };
        let now = clock();
        state.expire(now);
        if let Some(deadline) = state.next_expiry() {
            maximum.min(deadline.saturating_duration_since(now))
        } else {
            // Serialize disarming with the first completion after an empty ledger.
            self.scheduled.store(false, Ordering::Release);
            maximum
        }
    }

    pub(super) fn current(&self) -> MutexGuard<'_, State> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.expire(Instant::now());
        state
    }

    pub(super) fn key(&self) -> Result<&hmac::Key, AdmissionError> {
        self.key.as_ref().map_err(|_| AdmissionError::Unavailable)
    }

    pub(in crate::api_runtime) fn request_digest(&self) -> Result<RequestDigest, AdmissionError> {
        Ok(RequestDigest::new(self.key()?, b"operation content"))
    }

    pub(in crate::api_runtime) fn lookup(&self, id: &Identity) -> Option<Snapshot> {
        self.current().get(id, None)
    }

    pub(in crate::api_runtime) fn completed(&self, key: &ReceiptKey) -> Option<Snapshot> {
        self.current()
            .get(&key.id, Some(key.sequence))
            .filter(|entry| entry.status() != Status::Pending)
    }

    pub(in crate::api_runtime) fn generate(
        self: &Arc<Self>,
        subject: Subject,
        fingerprint: MatchTag,
    ) -> Result<(Identity, Admission), AdmissionError> {
        self.allocate(subject, fingerprint, Identity::generate)
    }

    pub(super) fn allocate(
        self: &Arc<Self>,
        subject: Subject,
        fingerprint: MatchTag,
        mut generate: impl FnMut() -> Result<Identity, AdmissionError>,
    ) -> Result<(Identity, Admission), AdmissionError> {
        // A generated ID must never replay a client's existing command.
        // Generate outside the lock but check and reserve in one transaction.
        for _ in 0..4 {
            let id = generate()?;
            let mut state = self.current();
            if state.reserved(&id) {
                continue;
            }
            let Decision::Prepared = state.prepare(&id, fingerprint)? else {
                return Err(AdmissionError::Unavailable);
            };
            let reservation = Reservation {
                store: Arc::clone(self),
                id: id.clone(),
                subject,
                armed: true,
            };
            return Ok((id, Admission::Fresh(reservation)));
        }
        Err(AdmissionError::Unavailable)
    }

    pub(in crate::api_runtime) async fn begin(
        self: &Arc<Self>,
        id: Identity,
        subject: Subject,
        fingerprint: MatchTag,
    ) -> Result<Admission, AdmissionError> {
        let decision = self.current().prepare(&id, fingerprint)?;
        match decision {
            Decision::Prepared => Ok(Admission::Fresh(Reservation {
                store: Arc::clone(self),
                id,
                subject,
                armed: true,
            })),
            Decision::Existing(snapshot) => Ok(Admission::Replay(snapshot)),
            Decision::Waiting(mut notice) => {
                // Only wait for the synchronous reservation. Never hold a
                // device permit or subscribe to a second execution.
                notice
                    .changed()
                    .await
                    .map_err(|_| AdmissionError::Unavailable)?;
                let sequence = *notice.borrow_and_update();
                self.current()
                    .get(&id, Some(sequence))
                    .map(Admission::Replay)
                    .ok_or(AdmissionError::Unavailable)
            }
        }
    }

    fn announce(&self, id: &Identity, status: Status) {
        // The ID alphabet has no JSON escape characters. Never add a name,
        // peer address, error detail, or request to this event.
        self.events.publish(
            "operationChanged",
            format!(
                "{{\"operationId\":\"{}\",\"status\":\"{}\"}}",
                id.text(),
                status.name()
            ),
        );
    }

    /// Poll cleanup inside the listener future. There is no detached worker,
    /// and idle entries do not need another request to expire.
    pub(in crate::api_runtime) async fn serve<F: Future<Output = ()>>(&self, listener: F) {
        let _timer = ListenerTimer::start(&self.timers);
        tokio::pin!(listener);
        loop {
            // Register before looking at deadlines. Notifications cannot race
            // the first transition from an empty ledger to a completed entry.
            let changed = self.changed.notified();
            let deadline = self.current().next_expiry();
            let maintenance = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = &mut listener => return,
                () = changed => {}
                () = maintenance => {}
            }
        }
    }
}

/// A provisional slot is not an accepted operation. Dropping it must not
/// create an event or reserve the identifier after a validation failure.
pub(in crate::api_runtime) struct Reservation {
    store: Arc<Registry>,
    id: Identity,
    subject: Subject,
    armed: bool,
}

impl Reservation {
    pub(in crate::api_runtime) fn accept(mut self) -> Completion {
        let (seq, signal) = self
            .store
            .current()
            .accept(self.id.clone(), self.subject.clone());
        self.armed = false;
        let completion = Completion {
            store: Arc::clone(&self.store),
            id: self.id.clone(),
            seq,
            armed: true,
        };
        if let Some(signal) = signal {
            signal.send_replace(seq);
        }
        self.store.announce(&self.id, Status::Pending);
        completion
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            let withdrawn = self.store.current().withdraw(&self.id);
            // Wake followers only after releasing the state lock.
            drop(withdrawn);
        }
    }
}

/// The only authority for the terminal transition lives in the device queue.
/// An abandoned envelope is conclusive loss of the result, unlike a timeout.
pub(in crate::api_runtime) struct Completion {
    store: Arc<Registry>,
    id: Identity,
    seq: u64,
    armed: bool,
}

pub(in crate::api_runtime) struct ReceiptKey {
    id: Identity,
    sequence: u64,
}

impl Completion {
    pub(in crate::api_runtime) fn key(&self) -> ReceiptKey {
        ReceiptKey {
            id: self.id.clone(),
            sequence: self.seq,
        }
    }

    fn settle(&mut self, reply: Arc<Answer>) {
        let status = reply.status();
        self.armed = false;
        let (changed, earlier) = {
            let mut state = self.store.current();
            let before = state.next_expiry();
            let changed = state.finish(self.seq, reply);
            let earlier = state
                .next_expiry()
                .is_some_and(|next| before.is_none_or(|old| next < old));
            if earlier {
                self.store.scheduled.store(true, Ordering::Release);
            }
            (changed, earlier)
        };
        if changed {
            if earlier {
                self.store.changed.notify_waiters();
            }
            self.store.announce(&self.id, status);
        }
    }

    pub(in crate::api_runtime) fn finish(mut self, answer: Answer) -> Arc<Answer> {
        let reply = Arc::new(answer);
        self.settle(Arc::clone(&reply));
        reply
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if self.armed {
            self.settle(Arc::new(Answer::Lost));
        }
    }
}
