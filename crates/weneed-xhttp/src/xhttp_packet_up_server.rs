// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::{
    PacketDrain, PacketInbox, PacketInboxError, PacketInboxLimits, PacketUpAccept,
};

mod response;
pub(crate) use response::{AdmittedPacket, ResponseTurn};

const DEFAULT_CANCELLATION_POLL: Duration = Duration::from_millis(100);

/// Internal blocking-reader policy for one packet-up application stream.
///
/// This is deliberately not part of the public XHTTP JSON surface. The
/// polling interval only bounds how long a blocked application read can take
/// to observe the listener-wide cancellation token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketUpServerPolicy {
    cancellation_poll: Duration,
}

impl PacketUpServerPolicy {
    /// Creates a policy with a non-zero cancellation polling interval.
    ///
    /// # Errors
    ///
    /// Returns an error when `cancellation_poll` is zero.
    pub const fn new(cancellation_poll: Duration) -> Result<Self, PacketUpServerPolicyError> {
        if cancellation_poll.is_zero() {
            return Err(PacketUpServerPolicyError::ZeroCancellationPoll);
        }
        Ok(Self { cancellation_poll })
    }

    #[must_use]
    pub const fn cancellation_poll(self) -> Duration {
        self.cancellation_poll
    }
}

impl Default for PacketUpServerPolicy {
    fn default() -> Self {
        Self {
            cancellation_poll: DEFAULT_CANCELLATION_POLL,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpServerPolicyError {
    ZeroCancellationPoll,
}

impl fmt::Display for PacketUpServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCancellationPoll => {
                formatter.write_str("packet-up cancellation polling interval must be non-zero")
            }
        }
    }
}

impl Error for PacketUpServerPolicyError {}

/// Failure before one packet is admitted into the ordered application stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpServerError {
    Cancelled,
    Closed,
    ReaderAlreadyTaken,
    Inbox(PacketInboxError),
}

impl fmt::Display for PacketUpServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("packet-up application stream was cancelled"),
            Self::Closed => formatter.write_str("packet-up application stream is closed"),
            Self::ReaderAlreadyTaken => {
                formatter.write_str("packet-up application reader was already taken")
            }
            Self::Inbox(error) => error.fmt(formatter),
        }
    }
}

impl Error for PacketUpServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inbox(error) => Some(error),
            Self::Cancelled | Self::Closed | Self::ReaderAlreadyTaken => None,
        }
    }
}

/// Cloneable admission side of one ordered packet-up application stream.
///
/// Concurrent HTTP handlers may clone this value. Admission itself is
/// serialized around the frozen `PacketInbox`, and an ACK is permitted only
/// after [`Self::admit`] returns `Ok`. The application reader is single-owner.
#[derive(Clone)]
pub struct PacketUpServerInbox {
    owner: Arc<PacketUpServerOwner>,
}

struct PacketUpServerOwner {
    shared: Arc<PacketUpServerShared>,
}

#[derive(Clone, Debug)]
pub struct ListenerByteBudget {
    max_bytes: u64,
    used: Arc<AtomicU64>,
}

impl ListenerByteBudget {
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            used: Arc::new(AtomicU64::new(0)),
        }
    }

    #[must_use]
    pub fn try_reserve(&self, bytes: usize) -> bool {
        let Ok(add) = u64::try_from(bytes) else {
            return false;
        };
        if add == 0 {
            return true;
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(add) else {
                return false;
            };
            if next > self.max_bytes {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let sub = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(sub))
            });
    }
}

struct PacketUpServerShared {
    cancellation: CancellationToken,
    policy: PacketUpServerPolicy,
    listener_budget: Option<ListenerByteBudget>,
    anchored_first_data: AtomicBool,
    state: Mutex<PacketUpServerState>,
    ready: Condvar,
    // H1 admission futures remain owned by their bounded HTTP requests. This
    // notification owns neither payloads nor detached producers.
    admission_ready: tokio::sync::Notify,
    // New arrivals and partial byte reads can unblock pre-admission
    // checks. A response only needs a whole slot release or termination.
    response_ready: tokio::sync::Notify,
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    async_ready: tokio::sync::Notify,
}

struct PacketUpServerState {
    upload_idle: Option<UploadIdle>,
    inbox: PacketInbox,
    reader_taken: bool,
    termination: PacketUpServerTermination,
    first_data: Option<(u64, Option<SocketAddr>)>,
    accounted_listener_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PacketUpServerTermination {
    Open,
    Closed,
    Cancelled,
    Undelivered,
    Failed(PacketInboxError),
}

#[derive(Clone, Copy)]
struct UploadIdle {
    duration: Duration,
    deadline: tokio::time::Instant,
}

impl PacketUpServerState {
    fn progress(&mut self) {
        if let Some(idle) = self.upload_idle.as_mut() {
            idle.deadline = tokio::time::Instant::now() + idle.duration;
        }
    }
}

impl PacketUpServerInbox {
    #[must_use]
    pub fn new(limits: PacketInboxLimits, cancellation: CancellationToken) -> Self {
        Self::new_with_policy(limits, cancellation, PacketUpServerPolicy::default())
    }

    #[must_use]
    pub fn new_with_policy(
        limits: PacketInboxLimits,
        cancellation: CancellationToken,
        policy: PacketUpServerPolicy,
    ) -> Self {
        Self::new_with_policy_and_listener_budget(limits, cancellation, policy, None)
    }

    #[must_use]
    pub fn new_with_policy_and_listener_budget(
        limits: PacketInboxLimits,
        cancellation: CancellationToken,
        policy: PacketUpServerPolicy,
        listener_budget: Option<ListenerByteBudget>,
    ) -> Self {
        let shared = Arc::new(PacketUpServerShared {
            cancellation,
            policy,
            listener_budget,
            anchored_first_data: AtomicBool::new(false),
            state: Mutex::new(PacketUpServerState {
                upload_idle: None,
                inbox: PacketInbox::new(limits),
                reader_taken: false,
                termination: PacketUpServerTermination::Open,
                first_data: None,
                accounted_listener_bytes: 0,
            }),
            ready: Condvar::new(),
            admission_ready: tokio::sync::Notify::new(),
            response_ready: tokio::sync::Notify::new(),
            #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
            async_ready: tokio::sync::Notify::new(),
        });
        Self {
            owner: Arc::new(PacketUpServerOwner { shared }),
        }
    }

    #[must_use]
    pub fn has_anchored_first_data(&self) -> bool {
        self.owner.shared.anchored_first_data.load(Ordering::Acquire)
    }

    /// Atomically validates, deduplicates, and admits one packet.
    ///
    /// # Errors
    ///
    /// Returns cancellation/closure state or the exact bounded inbox failure.
    pub fn admit(
        &self,
        sequence: u64,
        payload: Vec<u8>,
    ) -> Result<PacketUpAccept, PacketUpServerError> {
        self.admit_retaining(sequence, &mut Some(payload))
    }

    /// Same atomic admission, retaining the caller's payload on pre-admission
    /// failure. Only the H1 request owner uses budget failures to wait; other
    /// callers keep the existing immediate-rejection behavior.
    ///
    /// # Errors
    ///
    /// Returns `PacketUpServerError` if validation, state transition, or transport execution fails.
    pub fn admit_retaining(
        &self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
    ) -> Result<PacketUpAccept, PacketUpServerError> {
        self.admit_with_authority(sequence, payload, None, None)?
            .ok_or(PacketUpServerError::Closed)
    }

    /// # Errors
    ///
    /// Returns `PacketUpServerError` if validation, state transition, or transport execution fails.
    pub fn admit_with_authority(
        &self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        lifetime: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority<'_>>,
        peer: Option<SocketAddr>,
    ) -> Result<Option<PacketUpAccept>, PacketUpServerError> {
        Ok(self.admit_for_response(sequence, payload, lifetime, peer, false)?
            .map(|admission| admission.accepted))
    }

    pub(crate) fn admit_for_response(
        &self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        lifetime: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority<'_>>,
        peer: Option<SocketAddr>,
        paired: bool,
    ) -> Result<Option<AdmittedPacket>, PacketUpServerError> {
        let shared = &self.owner.shared;
        let mut state = shared.lock_state();
        // Check after obtaining the original lock: waiting for that lock must
        // not authorize admission after the request authority has ended.
        if lifetime
            .is_some_and(crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::is_finished)
        {
            return Ok(None);
        }
        if shared.observe_cancellation(&mut state) {
            drop(state);
            shared.notify_readers();
            return Err(PacketUpServerError::Cancelled);
        }
        if shared.expire_upload_idle(&mut state) {
            drop(state);
            shared.notify_readers();
            return Err(PacketUpServerError::Closed);
        }
        match state.termination {
            PacketUpServerTermination::Open => {}
            PacketUpServerTermination::Closed | PacketUpServerTermination::Undelivered => return Err(PacketUpServerError::Closed),
            PacketUpServerTermination::Cancelled => return Err(PacketUpServerError::Cancelled),
            PacketUpServerTermination::Failed(error) => {
                return Err(PacketUpServerError::Inbox(error));
            }
        }

        let has_data = payload.as_ref().is_some_and(|bytes| !bytes.is_empty());
        let fills_gap = paired && state.inbox.first_missing() == sequence;
        let advances = has_data && state.inbox.next_sequence() == sequence;
        let bytes_before = state.inbox.buffered_bytes();
        let mut reserved_bytes = 0usize;
        let result = state.inbox.accept_retaining_with_budget(sequence, payload, |needed| {
            if let Some(budget) = &shared.listener_budget {
                if budget.try_reserve(needed) {
                    reserved_bytes = needed;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
        let kept_bytes = state.inbox.buffered_bytes().saturating_sub(bytes_before);
        if kept_bytes > 0 {
            state.accounted_listener_bytes = state
                .accounted_listener_bytes
                .saturating_add(kept_bytes);
        }
        if reserved_bytes > kept_bytes
            && let Some(budget) = &shared.listener_budget
        {
            budget.release(reserved_bytes - kept_bytes);
        }
        match result {
            Ok(accepted) => {
                if accepted == PacketUpAccept::New && advances {
                    state.progress();
                }
                if accepted == PacketUpAccept::New && has_data
                    && state.first_data.is_none_or(|(first, _)| sequence < first)
                {
                    // Keep the lowest nonempty sequence. A duplicate never
                    // replaces the source of previously admitted bytes.
                    state.first_data = Some((sequence, peer));
                }
                if state
                    .first_data
                    .is_some_and(|(first, _)| first <= state.inbox.next_sequence())
                {
                    shared.anchored_first_data.store(true, Ordering::Release);
                }
                let turn = if fills_gap && accepted == PacketUpAccept::New {
                    ResponseTurn::capture(shared, &state.inbox)
                } else {
                    None
                };
                drop(state);
                if accepted == PacketUpAccept::New {
                    shared.notify_input();
                }
                Ok(Some(AdmittedPacket { accepted, turn }))
            }
            Err(error @ PacketInboxError::InvariantViolation) => {
                PacketUpServerShared::fail_locked(&mut state, shared.listener_budget.as_ref(), error);
                drop(state);
                shared.notify_readers();
                Err(PacketUpServerError::Inbox(error))
            }
            Err(error @ (PacketInboxError::ByteBudgetExceeded | PacketInboxError::PacketBudgetExceeded)) => {
                let first = state.inbox.next_sequence();
                let ready = state.inbox.has_next_packet();
                let buffered = state.inbox.buffered_packets();
                drop(state);
                weneed_transport_core::diag_observe::note_lifecycle_event("xhttp:packet_capacity", || {
                    format!("{error:?}/incoming-{sequence}/next-{first}/ready-{ready}/packets-{buffered}/bytes-{bytes_before}")
                });
                Err(PacketUpServerError::Inbox(error))
            }
            Err(error) => Err(PacketUpServerError::Inbox(error)),
        }
    }

    /// Transfers the unique blocking reader to the application layer.
    ///
    /// # Errors
    ///
    /// Rejects a second reader or a stream already closed/cancelled/failed.
    pub fn take_reader(&self) -> Result<PacketUpServerReader, PacketUpServerError> {
        let shared = &self.owner.shared;
        let mut state = shared.lock_state();
        if shared.observe_cancellation(&mut state) {
            drop(state);
            shared.notify_readers();
            return Err(PacketUpServerError::Cancelled);
        }
        match state.termination {
            PacketUpServerTermination::Open => {}
            PacketUpServerTermination::Closed | PacketUpServerTermination::Undelivered => return Err(PacketUpServerError::Closed),
            PacketUpServerTermination::Cancelled => return Err(PacketUpServerError::Cancelled),
            PacketUpServerTermination::Failed(error) => {
                return Err(PacketUpServerError::Inbox(error));
            }
        }
        if state.reader_taken {
            return Err(PacketUpServerError::ReaderAlreadyTaken);
        }
        state.reader_taken = true;
        Ok(PacketUpServerReader {
            shared: Arc::clone(shared),
        })
    }

    pub(crate) fn arm_idle(&self, duration: Duration) -> bool {
        let mut state = self.owner.shared.lock_state();
        if state.termination == PacketUpServerTermination::Open && state.upload_idle.is_none() {
            state.upload_idle = Some(UploadIdle { duration, deadline: tokio::time::Instant::now() + duration });
            return true;
        }
        false
    }

    /// Recheck progress under the same lock as admission. Neither a stale
    /// timer nor a late POST may win after the other already committed.
    pub(crate) fn idle_deadline(&self) -> Option<tokio::time::Instant> {
        let shared = &self.owner.shared;
        let mut state = shared.lock_state();
        if shared.expire_upload_idle(&mut state) {
            drop(state);
            shared.notify_readers();
            return None;
        }
        if state.termination != PacketUpServerTermination::Open {
            return None;
        }
        state.upload_idle.map(|idle| idle.deadline)
    }

    /// Idempotently closes the application stream and wakes its reader.
    pub fn close(&self) {
        self.owner.shared.close(PacketUpServerTermination::Closed);
    }

    /// Register and enable this notification before checking admission under
    /// the original locks, so a consumer cannot release capacity between the
    /// check and waiter registration.
    pub fn admission_changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.owner.shared.admission_ready.notified()
    }

    pub async fn cancelled(&self) {
        self.owner.shared.cancellation.cancelled().await;
    }
}

impl fmt::Debug for PacketUpServerInbox {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.owner.shared.lock_state();
        formatter
            .debug_struct("PacketUpServerInbox")
            .field("inbox", &state.inbox)
            .field("reader_taken", &state.reader_taken)
            .field("termination", &state.termination)
            .finish()
    }
}

impl Drop for PacketUpServerOwner {
    fn drop(&mut self) {
        self.shared.close(PacketUpServerTermination::Closed);
    }
}

/// Unique blocking application reader for one packet-up session.
pub struct PacketUpServerReader {
    shared: Arc<PacketUpServerShared>,
}

#[cfg(feature = "transport-xhttp")]
impl PacketUpServerReader {
    #[must_use]
    pub fn first_data_peer(&self) -> Option<SocketAddr> {
        let state = self.shared.lock_state();
        // An out-of-order candidate becomes usable only after empty earlier
        // sequences are consumed and its first bytes are ready in order.
        state.first_data.and_then(|(sequence, peer)| {
            (sequence <= state.inbox.next_sequence()).then_some(peer).flatten()
        })
    }
}

impl Read for PacketUpServerReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        let mut state = self.shared.lock_state();
        loop {
            if let Some(copied) = self.shared.read_ready(&mut state, output)? {
                return Ok(copied);
            }
            let waited = self
                .shared
                .ready
                .wait_timeout(state, self.shared.policy.cancellation_poll())
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = waited.0;
        }
    }
}

#[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
impl PacketUpServerReader {
    /// Waits without a blocking worker while retaining the unique reader.
    /// A pending future consumes no payload, so cancelling it permits a later
    /// read on this same owner without losing bytes or a packet sequence.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_async(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            let notified = self.shared.async_ready.notified();
            tokio::pin!(notified);
            // Register before inspecting the inbox: notify_waiters does not
            // retain a permit for a future that has not registered yet.
            notified.as_mut().enable();
            let ready = {
                let mut state = self.shared.lock_state();
                self.shared.read_ready(&mut state, output)?
            };
            if let Some(copied) = ready {
                return Ok(copied);
            }
            tokio::select! {
                () = &mut notified => {}
                () = self.shared.cancellation.cancelled() => {}
            }
        }
    }
}

impl fmt::Debug for PacketUpServerReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketUpServerReader")
            .finish_non_exhaustive()
    }
}

impl Drop for PacketUpServerReader {
    fn drop(&mut self) {
        self.shared.close(PacketUpServerTermination::Closed);
    }
}

impl PacketUpServerShared {
    fn expire_upload_idle(&self, state: &mut PacketUpServerState) -> bool {
        if state.termination != PacketUpServerTermination::Open
            || state.upload_idle.is_none_or(|idle| tokio::time::Instant::now() < idle.deadline)
        {
            return false;
        }
        state.termination = if state.inbox.buffered_packets() == 0 {
            PacketUpServerTermination::Closed
        } else {
            // A hole in POST sequence numbers is not successful delivery.
            PacketUpServerTermination::Undelivered
        };
        state.inbox.close();
        self.release_accounted_listener_bytes(state);
        true
    }

    fn notify_readers(&self) {
        self.response_ready.notify_waiters();
        self.notify_input();
    }

    fn notify_input(&self) {
        self.ready.notify_all();
        // Includes successful empty-packet advancement and terminal changes.
        self.admission_ready.notify_waiters();
        #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
        self.async_ready.notify_waiters();
    }

    /// Shared, nonblocking state step for both execution adapters. All inbox
    /// consumption and terminal transitions stay under the original mutex.
    fn read_ready(
        &self,
        state: &mut PacketUpServerState,
        output: &mut [u8],
    ) -> io::Result<Option<usize>> {
        if self.observe_cancellation(state) || self.expire_upload_idle(state) {
            self.notify_readers();
        }
        match state.termination {
            PacketUpServerTermination::Open => {}
            PacketUpServerTermination::Closed => return Ok(Some(0)),
            PacketUpServerTermination::Undelivered => return Err(io::ErrorKind::TimedOut.into()),
            PacketUpServerTermination::Cancelled => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "packet-up application stream was cancelled",
                ));
            }
            PacketUpServerTermination::Failed(error) => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
        }
        let packets_before = state.inbox.buffered_packets();
        let bytes_before = state.inbox.buffered_bytes();
        let copied = state.inbox.copy_ready(output);
        let bytes_after = state.inbox.buffered_bytes();
        let freed = bytes_before
            .saturating_sub(bytes_after)
            .min(state.accounted_listener_bytes);
        if freed > 0 {
            state.accounted_listener_bytes -= freed;
            if let Some(budget) = &self.listener_budget {
                budget.release(freed);
            }
        }
        let released_slot = state.inbox.buffered_packets() < packets_before;
        if released_slot {
            self.response_ready.notify_waiters();
        }
        if released_slot || bytes_after < bytes_before {
            self.admission_ready.notify_waiters();
        }
        match copied {
            Ok(PacketDrain::Data(copied)) => {
                if copied > 0 {
                    state.progress();
                }
                Ok(Some(copied))
            }
            Ok(PacketDrain::Pending) => Ok(None),
            Err(PacketInboxError::Closed) => {
                state.termination = PacketUpServerTermination::Closed;
                self.response_ready.notify_waiters();
                Ok(Some(0))
            }
            Err(error) => {
                Self::fail_locked(state, self.listener_budget.as_ref(), error);
                self.notify_readers();
                Err(io::Error::new(io::ErrorKind::InvalidData, error))
            }
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, PacketUpServerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn release_accounted_listener_bytes(&self, state: &mut PacketUpServerState) {
        let freed = std::mem::take(&mut state.accounted_listener_bytes);
        if freed > 0
            && let Some(budget) = &self.listener_budget
        {
            budget.release(freed);
        }
    }

    fn observe_cancellation(&self, state: &mut PacketUpServerState) -> bool {
        if self.cancellation.is_cancelled() && state.termination == PacketUpServerTermination::Open
        {
            state.inbox.close();
            self.release_accounted_listener_bytes(state);
            state.termination = PacketUpServerTermination::Cancelled;
            true
        } else {
            false
        }
    }

    fn fail_locked(state: &mut PacketUpServerState, listener_budget: Option<&ListenerByteBudget>, error: PacketInboxError) {
        if state.termination == PacketUpServerTermination::Open {
            state.inbox.close();
            let freed = std::mem::take(&mut state.accounted_listener_bytes);
            if freed > 0
                && let Some(budget) = listener_budget
            {
                budget.release(freed);
            }
            state.termination = PacketUpServerTermination::Failed(error);
        }
    }

    fn close(&self, termination: PacketUpServerTermination) {
        let mut state = self.lock_state();
        if state.termination == PacketUpServerTermination::Open {
            state.inbox.close();
            self.release_accounted_listener_bytes(&mut state);
            state.termination = termination;
            drop(state);
            self.notify_readers();
        }
    }
}

#[cfg(all(test, feature = "experimental-h1-async"))]
#[path = "unit_tests/xhttp_packet_up_server_async_tests.rs"]
mod async_tests;

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::Instant;

    use super::*;

    fn limits(packets: usize, bytes: usize, payload: usize) -> PacketInboxLimits {
        PacketInboxLimits::new(packets, bytes, payload, packets.max(8)).unwrap()
    }

    fn server() -> (PacketUpServerInbox, CancellationToken) {
        let cancellation = CancellationToken::new();
        (
            PacketUpServerInbox::new_with_policy(
                limits(4, 64, 32),
                cancellation.clone(),
                PacketUpServerPolicy::new(Duration::from_millis(5)).unwrap(),
            ),
            cancellation,
        )
    }

    #[test]
    fn rejects_zero_cancellation_poll() {
        assert_eq!(
            PacketUpServerPolicy::new(Duration::ZERO).unwrap_err(),
            PacketUpServerPolicyError::ZeroCancellationPoll
        );
    }

    #[test]
    fn reader_is_unique_and_preserves_packet_order() {
        let (server, _) = server();
        let mut reader = server.take_reader().unwrap();
        assert_eq!(
            server.take_reader().unwrap_err(),
            PacketUpServerError::ReaderAlreadyTaken
        );

        assert_eq!(
            server.admit(1, b"world".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        let (sent, received) = mpsc::channel();
        let read_thread = thread::spawn(move || {
            let mut first = [0u8; 5];
            reader.read_exact(&mut first).unwrap();
            sent.send(first).unwrap();
            let mut second = [0u8; 5];
            reader.read_exact(&mut second).unwrap();
            sent.send(second).unwrap();
        });
        assert!(received.recv_timeout(Duration::from_millis(30)).is_err());

        assert_eq!(
            server.admit(0, b"hello".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(1)).unwrap(),
            *b"hello"
        );
        assert_eq!(
            received.recv_timeout(Duration::from_secs(1)).unwrap(),
            *b"world"
        );
        read_thread.join().unwrap();
    }

    #[test]
    fn admission_is_the_ack_barrier_for_duplicates_and_conflicts() {
        let (server, _) = server();
        assert_eq!(
            server.admit(0, b"same".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(
            server.admit(0, b"same".to_vec()).unwrap(),
            PacketUpAccept::Duplicate
        );
        assert_eq!(
            server.admit(0, b"different".to_vec()).unwrap_err(),
            PacketUpServerError::Inbox(PacketInboxError::DuplicatePayloadConflict)
        );

        let mut reader = server.take_reader().unwrap();
        let mut output = [0u8; 4];
        reader.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"same");
        assert_eq!(
            server.admit(0, b"same".to_vec()).unwrap(),
            PacketUpAccept::Duplicate
        );

        let stale_server = PacketUpServerInbox::new(
            PacketInboxLimits::new(1, 4, 4, 1).unwrap(),
            CancellationToken::new(),
        );
        let mut stale_reader = stale_server.take_reader().unwrap();
        stale_server.admit(0, b"a".to_vec()).unwrap();
        stale_reader.read_exact(&mut [0u8; 1]).unwrap();
        stale_server.admit(1, b"b".to_vec()).unwrap();
        assert_eq!(
            stale_server.admit(0, b"z".to_vec()).unwrap(),
            PacketUpAccept::StaleDuplicate
        );
    }

    #[test]
    fn failed_admission_does_not_mutate_the_queue() {
        let cancellation = CancellationToken::new();
        let server = PacketUpServerInbox::new(limits(1, 4, 4), cancellation);
        assert_eq!(
            server.admit(1, b"full".to_vec()).unwrap(),
            PacketUpAccept::New
        );
        assert_eq!(
            server.admit(2, b"x".to_vec()).unwrap_err(),
            PacketUpServerError::Inbox(PacketInboxError::PacketBudgetExceeded)
        );
        assert_eq!(
            server.admit(2, b"oversized".to_vec()).unwrap_err(),
            PacketUpServerError::Inbox(PacketInboxError::PayloadTooLarge {
                actual: 9,
                maximum: 4,
            })
        );

        let state = server.owner.shared.lock_state();
        assert_eq!(state.inbox.buffered_packets(), 1);
        assert_eq!(state.inbox.buffered_bytes(), 4);
    }

    #[test]
    fn concurrent_identical_admissions_have_one_new_owner() {
        let cancellation = CancellationToken::new();
        let server = PacketUpServerInbox::new(limits(4, 64, 32), cancellation);
        let mut reader = server.take_reader().unwrap();
        let barrier = Arc::new(Barrier::new(17));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let server = server.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                barrier.wait();
                server.admit(0, b"same".to_vec())
            }));
        }
        barrier.wait();

        let mut new = 0;
        let mut duplicate = 0;
        for thread in threads {
            match thread.join().unwrap().unwrap() {
                PacketUpAccept::New => new += 1,
                PacketUpAccept::Duplicate => duplicate += 1,
                PacketUpAccept::StaleDuplicate => panic!("sequence zero was not delivered yet"),
            }
        }
        assert_eq!(new, 1);
        assert_eq!(duplicate, 15);
        let mut output = [0u8; 4];
        reader.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"same");
    }

    #[test]
    fn close_and_admit_race_has_only_atomic_outcomes() {
        for _ in 0..50 {
            let (server, _) = server();
            let mut reader = server.take_reader().unwrap();
            let barrier = Arc::new(Barrier::new(3));
            let closing_server = server.clone();
            let closing_barrier = Arc::clone(&barrier);
            let close_thread = thread::spawn(move || {
                closing_barrier.wait();
                closing_server.close();
            });
            let admitting_server = server.clone();
            let admitting_barrier = Arc::clone(&barrier);
            let admit_thread = thread::spawn(move || {
                admitting_barrier.wait();
                admitting_server.admit(0, b"x".to_vec())
            });
            barrier.wait();

            close_thread.join().unwrap();
            let outcome = admit_thread.join().unwrap();
            assert!(matches!(
                outcome,
                Ok(PacketUpAccept::New) | Err(PacketUpServerError::Closed)
            ));
            assert_eq!(reader.read(&mut [0u8; 1]).unwrap(), 0);
            assert_eq!(
                server.admit(1, b"late".to_vec()).unwrap_err(),
                PacketUpServerError::Closed
            );
        }
    }

    #[test]
    fn empty_packet_can_unlock_the_next_payload() {
        let (server, _) = server();
        let mut reader = server.take_reader().unwrap();
        server.admit(1, b"next".to_vec()).unwrap();
        let (sent, received) = mpsc::channel();
        let read_thread = thread::spawn(move || {
            let mut output = [0u8; 4];
            reader.read_exact(&mut output).unwrap();
            sent.send(output).unwrap();
        });
        assert!(received.recv_timeout(Duration::from_millis(30)).is_err());
        server.admit(0, Vec::new()).unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(1)).unwrap(),
            *b"next"
        );
        read_thread.join().unwrap();
    }

    #[test]
    fn explicit_close_wakes_a_blocked_reader_with_eof() {
        let (server, _) = server();
        let mut reader = server.take_reader().unwrap();
        let (sent, received) = mpsc::channel();
        let read_thread = thread::spawn(move || sent.send(reader.read(&mut [0u8; 8])).unwrap());
        assert!(received.recv_timeout(Duration::from_millis(30)).is_err());
        server.close();
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap(),
            0
        );
        read_thread.join().unwrap();
        assert_eq!(
            server.admit(0, b"late".to_vec()).unwrap_err(),
            PacketUpServerError::Closed
        );
    }

    #[test]
    fn cancellation_wakes_a_blocked_reader_with_terminal_io_error() {
        let (server, cancellation) = server();
        let mut reader = server.take_reader().unwrap();
        let (sent, received) = mpsc::channel();
        let read_thread = thread::spawn(move || sent.send(reader.read(&mut [0u8; 8])).unwrap());
        assert!(received.recv_timeout(Duration::from_millis(30)).is_err());

        let started = Instant::now();
        cancellation.cancel();
        let error = received
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(started.elapsed() < Duration::from_secs(1));
        read_thread.join().unwrap();
        assert_eq!(
            server.admit(0, Vec::new()).unwrap_err(),
            PacketUpServerError::Cancelled
        );
    }

    #[test]
    fn final_admission_owner_drop_wakes_reader_and_reader_drop_closes_admission() {
        let (first_server, _) = server();
        let mut reader = first_server.take_reader().unwrap();
        let clone = first_server.clone();
        drop(first_server);
        assert_eq!(clone.admit(0, b"x".to_vec()).unwrap(), PacketUpAccept::New);
        drop(clone);
        let mut output = [0u8; 1];
        assert_eq!(reader.read(&mut output).unwrap(), 0);

        let (second_server, _) = server();
        let reader = second_server.take_reader().unwrap();
        drop(reader);
        assert_eq!(
            second_server.admit(0, Vec::new()).unwrap_err(),
            PacketUpServerError::Closed
        );
    }

    #[test]
    fn empty_application_read_is_non_blocking() {
        let (server, _) = server();
        let mut reader = server.take_reader().unwrap();
        assert_eq!(reader.read(&mut []).unwrap(), 0);
    }
}
