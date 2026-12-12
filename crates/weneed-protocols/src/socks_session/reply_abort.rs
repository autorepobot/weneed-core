// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::SocksReplyCode;

#[cfg(windows)]
use super::SocksReplyPrimaryFailure;
use super::session::{SocksRelayIoFact, SocksRelayIoStage};
use super::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::socks_handshake::SocksReplyVersion;
use crate::{
    EstablishedTcpAbortHandle, EstablishedTcpWriteHalf, SocksHandshakeError, SocksHandshakeIoError,
};

pub(super) const fn connect_rejection_code(error: SocksHandshakeIoError) -> Option<SocksReplyCode> {
    match error {
        SocksHandshakeIoError::Machine(SocksHandshakeError::ConnectRejected { reply, .. }) => {
            Some(reply)
        }
        SocksHandshakeIoError::Machine(_)
        | SocksHandshakeIoError::Rejected(_)
        | SocksHandshakeIoError::Cancelled
        | SocksHandshakeIoError::DeadlineExceeded
        | SocksHandshakeIoError::DeadlineOverflow
        | SocksHandshakeIoError::UnexpectedEof
        | SocksHandshakeIoError::Read { .. }
        | SocksHandshakeIoError::Write { .. }
        | SocksHandshakeIoError::WriteZero { .. }
        | SocksHandshakeIoError::TimeoutControl { .. }
        | SocksHandshakeIoError::SocketControl(_)
        | SocksHandshakeIoError::SocketRestoreFailed { .. } => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FlowControl {
    Complete {},
    Cancelled,
}

#[allow(
    clippy::too_many_arguments,
    reason = "Synchronous CONNECT reply writer takes explicit socket, version, code, bound addr, deadline, poll interval, cancellation, and optional observer"
)]
pub(super) fn write_connect_reply(
    socket: &mut TcpStream,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
) -> Result<FlowControl, SocksSessionError> {
    #[cfg(windows)]
    return write_windows_connect_reply(
        socket,
        version,
        code,
        bound,
        deadline,
        poll_interval,
        cancellation,
        &mut crate::socks_handshake::SystemHandshakeClock,
    );
    #[cfg(not(windows))]
    write_blocking_connect_reply(
        socket,
        version,
        code,
        bound,
        deadline,
        poll_interval,
        cancellation,
    )
}

#[cfg(not(windows))]
#[allow(
    clippy::too_many_arguments,
    reason = "Non-Windows blocking CONNECT reply writer takes explicit socket, version, code, bound addr, deadline, poll interval, cancellation, and optional observer"
)]
pub(super) fn write_blocking_connect_reply(
    socket: &mut TcpStream,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
) -> Result<FlowControl, SocksSessionError> {
    let reply = version.encode(code, bound);
    let mut committed = 0;
    while committed < reply.as_slice().len() {
        if cancellation.is_cancelled() {
            return Ok(FlowControl::Cancelled);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SocksSessionError::ReplyDeadlineExceeded { code, committed });
        };
        if remaining.is_zero() {
            return Err(SocksSessionError::ReplyDeadlineExceeded { code, committed });
        }
        socket
            .set_write_timeout(Some(remaining.min(poll_interval)))
            .map_err(|error| SocksSessionError::ReplyTimeoutControl {
                code,
                committed,
                kind: error.kind(),
            })?;
        let Some(remaining) = reply.as_slice().get(committed..) else {
            break;
        };
        match socket.write(remaining) {
            Ok(0) => {
                return Err(SocksSessionError::ReplyWriteZero { code, committed });
            }
            Ok(written) => {
                committed += written;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                return Err(SocksSessionError::ReplyWrite {
                    code,
                    committed,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(FlowControl::Complete {})
}

#[cfg(windows)]
pub(super) struct ReplyProgress<'a, C> {
    pub(super) clock: &'a mut C,
    pub(super) committed: usize,
}

#[cfg(windows)]
pub(super) fn reply_remaining<C: crate::socks_handshake::HandshakeClock>(
    state: &mut ReplyProgress<'_, C>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Duration, SocksReplyPrimaryFailure> {
    if cancellation.is_cancelled() {
        return Err(SocksReplyPrimaryFailure::Cancelled);
    }
    let now = state.clock.now();
    if now >= deadline {
        return Err(SocksReplyPrimaryFailure::DeadlineExceeded);
    }
    Ok(deadline.duration_since(now))
}

#[cfg(windows)]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Keep the bounded reply transaction, its original authority and dual-error mapping together"
)]
pub(super) fn write_windows_connect_reply<
    I: crate::socks_frontend_io::FrontendSocket,
    C: crate::socks_handshake::HandshakeClock,
>(
    socket: &mut I,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    bound: std::net::SocketAddr,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<FlowControl, SocksSessionError> {
    use crate::socks_frontend_io::{FrontendError, FrontendPrimary, with_windows_frontend_io};
    use crate::socks_handshake::HandshakeIo;

    let reply = version.encode(code, bound);
    let bytes = reply.as_slice();
    let mut state = ReplyProgress {
        clock,
        committed: 0,
    };
    let result = with_windows_frontend_io(
        socket,
        &mut state,
        cancellation,
        |state| reply_remaining(state, deadline, cancellation).map(|_| ()),
        |io, state| {
            while state.committed < bytes.len() {
                reply_remaining(state, deadline, cancellation)?;
                let Some(remaining) = bytes.get(state.committed..) else {
                    break;
                };
                match io.write(remaining) {
                    Ok(0) => {
                        return Err(SocksReplyPrimaryFailure::WriteZero);
                    }
                    Ok(written) => {
                        state.committed += written;
                        reply_remaining(state, deadline, cancellation)?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        let slice =
                            reply_remaining(state, deadline, cancellation)?.min(poll_interval);
                        io.wait_slice(slice);
                        reply_remaining(state, deadline, cancellation)?;
                    }
                    Err(error) => {
                        // A real syscall TimedOut is a hard failure, never a wait.
                        return Err(SocksReplyPrimaryFailure::Write { kind: error.kind() });
                    }
                }
            }
            Ok(FlowControl::Complete {})
        },
    );
    let committed = state.committed;
    let primary = |error| match error {
        FrontendPrimary::Operation(error) => error,
        FrontendPrimary::Control(error) => SocksReplyPrimaryFailure::SocketControl(error),
    };
    match result {
        Ok(flow) => Ok(flow),
        Err(FrontendError::Restore {
            primary: cause,
            failure,
        }) => Err(SocksSessionError::ReplySocketRestoreFailed {
            code,
            committed,
            primary: cause.map(primary),
            failure,
        }),
        Err(FrontendError::Primary(error)) => match primary(error) {
            SocksReplyPrimaryFailure::Cancelled => Ok(FlowControl::Cancelled),
            SocksReplyPrimaryFailure::DeadlineExceeded => {
                Err(SocksSessionError::ReplyDeadlineExceeded { code, committed })
            }
            SocksReplyPrimaryFailure::Write { kind } => Err(SocksSessionError::ReplyWrite {
                code,
                committed,
                kind,
            }),
            SocksReplyPrimaryFailure::WriteZero => {
                Err(SocksSessionError::ReplyWriteZero { code, committed })
            }
            SocksReplyPrimaryFailure::SocketControl(failure) => {
                Err(SocksSessionError::ReplySocketControl {
                    code,
                    committed,
                    failure,
                })
            }
        },
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep initial-prefix ownership, stop admission and exact error-source recording together"
)]
pub(super) fn write_initial_payload(
    target: &mut EstablishedTcpWriteHalf,
    payload: &[u8],
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    committed: &mut usize,
) -> Result<InitialPayloadControl, SocksSessionError> {
    if payload.is_empty() {
        return Ok(InitialPayloadControl::Complete);
    }
    write_initial_payload_bytes(target, payload, cancellation, abort, committed)
}

/// Writes the pipelined initial application payload into `target` while honoring cancellation.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if writing returns zero bytes or a non-retryable I/O error.
pub fn write_initial_payload_bytes(
    target: &mut impl Write,
    payload: &[u8],
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    committed: &mut usize,
) -> Result<InitialPayloadControl, SocksSessionError> {
    while *committed < payload.len() {
        if cancellation.is_cancelled() {
            return Ok(InitialPayloadControl::Cancelled);
        }
        let Some(remaining) = payload.get(*committed..) else {
            break;
        };
        let written = target.write(remaining);
        match written {
            Ok(0) => {
                return Err(SocksSessionError::InitialPayloadWriteZero {
                    committed: *committed,
                });
            }
            Ok(written) => {
                if let Some(policy) = &abort.policy {
                    policy.add_committed_bytes(SocksRelayDirection::Uplink, written as u64);
                }
                *committed += written;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                abort.record_io(
                    SocksRelayIoStage::InitialWrite,
                    SocksRelayDirection::Uplink,
                    SocksRelayOperation::Write,
                    &error,
                    cancellation,
                );
                return Err(SocksSessionError::InitialPayloadWrite {
                    committed: *committed,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(InitialPayloadControl::Complete)
}

pub enum InitialPayloadControl {
    Complete,
    Cancelled,
}

pub(super) const POLICY_EOF_NONE: u64 = u64::MAX;

pub(super) struct SyncRelayPolicyState {
    pub(super) admitted: Option<crate::AdmittedPolicySession>,
    pub(super) timeouts: Option<EffectiveStreamTimeouts>,
    pub(super) live_counters: Option<crate::stats_runtime::ActiveConnectionCounters>,
    pub(super) started_at: Instant,
    pub(super) last_activity_ns: AtomicU64,
    pub(super) uplink_eof_ns: AtomicU64,
    pub(super) downlink_eof_ns: AtomicU64,
    pub(super) triggered: AtomicBool,
}

impl SyncRelayPolicyState {
    pub(super) fn new(
        admitted: Option<crate::AdmittedPolicySession>,
        timeouts: Option<EffectiveStreamTimeouts>,
        live_counters: Option<crate::stats_runtime::ActiveConnectionCounters>,
    ) -> Self {
        Self {
            admitted,
            timeouts,
            live_counters,
            started_at: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            uplink_eof_ns: AtomicU64::new(POLICY_EOF_NONE),
            downlink_eof_ns: AtomicU64::new(POLICY_EOF_NONE),
            triggered: AtomicBool::new(false),
        }
    }

    pub(super) fn elapsed_ns(&self) -> u64 {
        // Reserve the EOF sentinel, as in the async relay.
        u64::try_from(self.started_at.elapsed().as_nanos())
            .unwrap_or(POLICY_EOF_NONE - 1)
            .min(POLICY_EOF_NONE - 1)
    }

    pub(super) fn add_committed_bytes(&self, direction: SocksRelayDirection, bytes: u64) {
        let Some(counters) = self.live_counters.as_ref().or_else(|| {
            self.timeouts
                .as_ref()
                .and_then(|t| t.live_counters.as_ref())
        }) else {
            return;
        };
        match direction {
            SocksRelayDirection::Uplink => counters.add_uplink_bytes(bytes),
            SocksRelayDirection::Downlink => counters.add_downlink_bytes(bytes),
        }
    }

    pub(super) fn record_activity(&self) {
        self.last_activity_ns
            .store(self.elapsed_ns(), Ordering::Release);
        if let Some(admitted) = &self.admitted {
            admitted.touch_activity();
        }
    }

    pub(super) fn record_eof(&self, direction: SocksRelayDirection) {
        let now = self.elapsed_ns();
        match direction {
            SocksRelayDirection::Uplink => {
                let _ = self.uplink_eof_ns.compare_exchange(
                    POLICY_EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            SocksRelayDirection::Downlink => {
                let _ = self.downlink_eof_ns.compare_exchange(
                    POLICY_EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    pub(super) fn should_cancel(&self) -> bool {
        if self.triggered.load(Ordering::Acquire) {
            return true;
        }
        if self
            .admitted
            .as_ref()
            .is_some_and(crate::AdmittedPolicySession::is_expired_or_cancelled)
        {
            self.triggered.store(true, Ordering::Release);
            return true;
        }
        self.check_timeouts(self.elapsed_ns())
    }

    fn check_timeouts(&self, now: u64) -> bool {
        if let Some(timeouts) = self.timeouts.as_ref() {
            let last_activity = self.last_activity_ns.load(Ordering::Acquire);
            if timeouts
                .conn_idle
                .is_some_and(|d| Duration::from_nanos(now.saturating_sub(last_activity)) >= d)
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
            let downlink_eof = self.downlink_eof_ns.load(Ordering::Acquire);
            if downlink_eof != POLICY_EOF_NONE
                && timeouts
                    .uplink_only
                    .is_some_and(|d| Duration::from_nanos(now.saturating_sub(downlink_eof)) >= d)
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
            let uplink_eof = self.uplink_eof_ns.load(Ordering::Acquire);
            if uplink_eof != POLICY_EOF_NONE
                && timeouts
                    .downlink_only
                    .is_some_and(|d| Duration::from_nanos(now.saturating_sub(uplink_eof)) >= d)
            {
                self.triggered.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }
}

pub struct RelayAbort {
    pub(super) first_io: OnceLock<SocksRelayIoFact>,
    pub(super) aborted: AtomicBool,

    pub(super) client: TcpStream,
    pub(super) target: Option<EstablishedTcpAbortHandle>,

    pub(super) policy: Option<Arc<SyncRelayPolicyState>>,
}

impl RelayAbort {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new_for_test(client: TcpStream) -> Self {
        Self {
            first_io: OnceLock::new(),
            aborted: AtomicBool::new(false),

            client,
            target: None,

            policy: None,
        }
    }

    pub(super) fn record_io(
        &self,
        stage: SocksRelayIoStage,
        direction: SocksRelayDirection,
        operation: SocksRelayOperation,
        error: &io::Error,
        cancellation: &CancellationToken,
    ) {
        let mut first = false;
        let fact = self.first_io.get_or_init(|| {
            first = true;
            SocksRelayIoFact {
                stage,
                direction,
                operation,
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
                observed_at: Instant::now(),
                caller_cancelled: cancellation.is_cancelled(),
                relay_aborted: self.is_aborted(),

                socks_peer: self.client.peer_addr().ok(),
                socks_local: self.client.local_addr().ok(),
            }
        });
        if first {
            crate::socks_relay_error_observation::observe_sync(fact, error);
        }
    }

    pub(super) fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.abort_sockets();
    }

    pub(super) fn abort_sockets(&self) {
        let _ignored = self.client.shutdown(Shutdown::Both);
        if let Some(target) = &self.target {
            target.abort();
        }
    }

    pub(super) fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }
}

#[test]
fn sync_relay_preserves_fractional_idle_and_half_close_budgets() {
    let budget = Duration::from_nanos(750_001);
    for direction in [None, Some(SocksRelayDirection::Uplink), Some(SocksRelayDirection::Downlink)] {
        let timeouts = EffectiveStreamTimeouts {
            conn_idle: direction.is_none().then_some(budget),
            uplink_only: matches!(direction, Some(SocksRelayDirection::Downlink)).then_some(budget),
            downlink_only: matches!(direction, Some(SocksRelayDirection::Uplink)).then_some(budget),
            udp_idle: None,
            buffer_bytes: 16_384,
            live_counters: None,
        };
        let policy = SyncRelayPolicyState::new(None, Some(timeouts), None);
        let since = match direction {
            None => &policy.last_activity_ns,
            Some(SocksRelayDirection::Uplink) => &policy.uplink_eof_ns,
            Some(SocksRelayDirection::Downlink) => &policy.downlink_eof_ns,
        };
        if direction.is_some() {
            assert!(!policy.check_timeouts(1_000_000));
        }
        since.store(1_000_123, Ordering::Release);
        assert!(!policy.check_timeouts(1_750_123));
        assert!(policy.check_timeouts(1_750_124));
        assert!(policy.should_cancel());
    }
}
