// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

use super::relay_io::{RelayClientIo, retry_io};
use super::reply_abort::{
    InitialPayloadControl, RelayAbort, SyncRelayPolicyState, write_initial_payload,
};
use super::session::{SocksFrontendCompletion, SocksRelayIoStage};
use super::{SocksRelayDirection, SocksRelayOperation, SocksSessionError, SocksSessionTermination};
use crate::{EstablishedTcpAbortHandle, EstablishedTcpReadHalf, EstablishedTcpWriteHalf};

pub(super) const RELAY_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDirectionOutcome {
    Eof,
    Cancelled,
    /// This exact I/O return selected the same caller's cancellation. Keep its
    /// original direction/operation/kind separately from the terminal category.
    CancelledIo {
        direction: SocksRelayDirection,
        operation: SocksRelayOperation,
        kind: io::ErrorKind,
    },
    Aborted,
    Failed(SocksSessionError),
    Panicked(SocksRelayDirection),
}

#[derive(Default)]
pub struct SocksRelayDirectionProgress {
    pub read_bytes: u64,
    pub committed_bytes: u64,
}

#[derive(Default)]
pub struct SocksRelayProgress {
    // The socket counters below start after the frontend prefix handoff.
    pub pipeline_committed: usize,
    pub uplink: SocksRelayDirectionProgress,
    pub downlink: SocksRelayDirectionProgress,
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "The optional bounded observer stays separate from relay resources"
)]
pub(super) fn relay_tcp(
    client: TcpStream,
    target_reader: EstablishedTcpReadHalf,
    mut target_writer: EstablishedTcpWriteHalf,
    target_abort: EstablishedTcpAbortHandle,
    initial_payload: Vec<u8>,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    completion: &mut SocksFrontendCompletion,
    policy: Option<Arc<SyncRelayPolicyState>>,
) -> Result<SocksSessionTermination, SocksSessionError> {
    let Some(client) = RelayClientIo::prepare(client, cancellation)? else {
        return Ok(SocksSessionTermination::Cancelled);
    };
    let client_writer = client
        .try_clone()
        .map_err(|error| SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Clone,
            kind: error.kind(),
        })?;
    let abort = Arc::new(RelayAbort {
        first_io: OnceLock::new(),
        aborted: AtomicBool::new(false),
        client: client
            .socket()
            .try_clone()
            .map_err(|error| SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Downlink,
                operation: SocksRelayOperation::Clone,
                kind: error.kind(),
            })?,
        target: Some(target_abort),
        policy,
    });

    let effective_poll_interval = if abort.policy.is_some() {
        poll_interval.min(Duration::from_millis(50))
    } else {
        poll_interval
    };
    // Configure SO_RCVTIMEO / SO_SNDTIMEO on both sockets before spawning the
    // bidirectional relay threads. On Darwin/XNU, calling setsockopt on a
    // socket after the opposite thread half-closes it and the peer closes can
    // fail with EINVAL even while unread response bytes remain buffered.
    if let Some(early) = prepare_relay_poll_intervals(
        &client,
        &client_writer,
        &target_reader,
        &target_writer,
        effective_poll_interval,
        !initial_payload.is_empty(),
        cancellation,
        &abort,
    ) {
        abort.abort();
        completion.first_relay_io = abort.first_io.get().copied();
        return early;
    }

    let uplink_abort = Arc::clone(&abort);
    let downlink_abort = Arc::clone(&abort);
    let SocksRelayProgress {
        pipeline_committed,
        uplink: uplink_progress,
        downlink: downlink_progress,
    } = &mut completion.relay_progress;
    let (uplink, downlink) = run_scoped_relay_pair(
        move || {
            // The sole pipelined prefix is forwarded once by this uploader.
            let initial = catch_unwind(AssertUnwindSafe(|| {
                write_initial_payload(
                    &mut target_writer,
                    &initial_payload,
                    cancellation,
                    &uplink_abort,
                    pipeline_committed,
                )
            }));
            match initial {
                Ok(Ok(InitialPayloadControl::Complete)) => {}
                Ok(Ok(InitialPayloadControl::Cancelled)) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Cancelled;
                }
                Ok(Err(error)) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Failed(error);
                }
                Err(_) => {
                    uplink_abort.abort();
                    return RelayDirectionOutcome::Panicked(SocksRelayDirection::Uplink);
                }
            }
            run_relay_worker(
                RelayReader::Client(client),
                RelayWriter::Target(target_writer),
                SocksRelayDirection::Uplink,
                poll_interval,
                cancellation,
                &uplink_abort,
                uplink_progress,
            )
        },
        move || {
            run_relay_worker(
                RelayReader::Target(target_reader),
                RelayWriter::Client(client_writer),
                SocksRelayDirection::Downlink,
                poll_interval,
                cancellation,
                &downlink_abort,
                downlink_progress,
            )
        },
    );

    if uplink != RelayDirectionOutcome::Eof || downlink != RelayDirectionOutcome::Eof {
        abort.abort();
    }
    let result = classify_relay_outcomes(uplink, downlink, cancellation);
    weneed_transport_core::diag_observe::note_lifecycle_event("sync:relay_terminal", || {
        relay_terminal_diagnostic(uplink, downlink, &result).to_owned()
    });
    completion.first_relay_io = abort.first_io.get().copied();
    result
}

pub fn run_scoped_relay_pair<U, D>(
    uplink: U,
    downlink: D,
) -> (RelayDirectionOutcome, RelayDirectionOutcome)
where
    U: FnOnce() -> RelayDirectionOutcome,
    D: FnOnce() -> RelayDirectionOutcome + Send,
{
    std::thread::scope(|scope| {
        let downlink = scope.spawn(downlink);
        let uplink = uplink();
        (
            uplink,
            join_relay_worker(downlink, SocksRelayDirection::Downlink),
        )
    })
}

pub(super) fn run_relay_worker(
    reader: RelayReader,
    writer: RelayWriter,
    direction: SocksRelayDirection,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    progress: &mut SocksRelayDirectionProgress,
) -> RelayDirectionOutcome {
    let result = catch_unwind(AssertUnwindSafe(|| {
        relay_direction(
            reader,
            writer,
            direction,
            poll_interval,
            cancellation,
            abort,
            progress,
        )
    }));
    match result {
        Ok(RelayDirectionOutcome::Failed(error)) => {
            abort.abort();
            RelayDirectionOutcome::Failed(error)
        }
        Ok(
            outcome
            @ (RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }),
        ) => {
            abort.abort();
            outcome
        }
        Ok(outcome) => outcome,
        Err(_panic_payload) => {
            abort.abort();
            RelayDirectionOutcome::Panicked(direction)
        }
    }
}

pub(super) fn join_relay_worker(
    worker: std::thread::ScopedJoinHandle<'_, RelayDirectionOutcome>,
    direction: SocksRelayDirection,
) -> RelayDirectionOutcome {
    match worker.join() {
        Ok(outcome) => outcome,
        Err(_panic_payload) => RelayDirectionOutcome::Panicked(direction),
    }
}

pub(super) fn relay_eof(
    writer: &mut RelayWriter,
    direction: SocksRelayDirection,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> RelayDirectionOutcome {
    if let Some(policy) = &abort.policy {
        policy.record_eof(direction);
    }
    let result = writer.close_write();
    match &result {
        Ok(()) => RelayDirectionOutcome::Eof,
        Err(error) => {
            let outcome = classify_relay_half_close_error(
                direction,
                error.kind(),
                relay_control(cancellation, abort),
            );
            if matches!(outcome, RelayDirectionOutcome::Failed(_)) {
                abort.record_io(
                    SocksRelayIoStage::CloseWrite,
                    direction,
                    SocksRelayOperation::HalfClose,
                    error,
                    cancellation,
                );
            }
            outcome
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Upfront timeout setup keeps explicit client/target halves, interval, initial-payload flag, cancellation, and abort owner"
)]
fn prepare_relay_poll_intervals(
    client_reader: &RelayClientIo,
    client_writer: &RelayClientIo,
    target_reader: &EstablishedTcpReadHalf,
    target_writer: &EstablishedTcpWriteHalf,
    poll_interval: Duration,
    has_initial_payload: bool,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> Option<Result<SocksSessionTermination, SocksSessionError>> {
    let steps = [
        (
            client_reader.read_poll(poll_interval),
            SocksRelayIoStage::ReadTimeout,
            SocksRelayDirection::Uplink,
            false,
        ),
        (
            target_writer.set_poll_interval(poll_interval),
            if has_initial_payload {
                SocksRelayIoStage::InitialTimeout
            } else {
                SocksRelayIoStage::WriteTimeout
            },
            SocksRelayDirection::Uplink,
            has_initial_payload,
        ),
        (
            target_reader.set_poll_interval(poll_interval),
            SocksRelayIoStage::ReadTimeout,
            SocksRelayDirection::Downlink,
            false,
        ),
        (
            client_writer.write_poll(poll_interval),
            SocksRelayIoStage::WriteTimeout,
            SocksRelayDirection::Downlink,
            false,
        ),
    ];
    for (result, stage, direction, initial_payload_error) in steps {
        let Err(error) = result else {
            continue;
        };
        abort.record_io(
            stage,
            direction,
            SocksRelayOperation::SetTimeout,
            &error,
            cancellation,
        );
        if let Some(outcome) = relay_control(cancellation, abort) {
            return Some(match outcome {
                RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. } => {
                    Ok(SocksSessionTermination::Cancelled)
                }
                _ => Err(SocksSessionError::RelayAborted),
            });
        }
        return Some(Err(if initial_payload_error {
            SocksSessionError::InitialPayloadTimeoutControl {
                committed: 0,
                kind: error.kind(),
            }
        } else {
            SocksSessionError::RelayIo {
                direction,
                operation: SocksRelayOperation::SetTimeout,
                kind: error.kind(),
            }
        }));
    }
    None
}

#[allow(
    clippy::too_many_lines,
    reason = "Maintain a single relay write cursor across partial writes and policy checks"
)]
pub(super) fn relay_direction(
    mut reader: RelayReader,
    mut writer: RelayWriter,
    direction: SocksRelayDirection,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    progress: &mut SocksRelayDirectionProgress,
) -> RelayDirectionOutcome {
    let poll_interval = if abort.policy.is_some() {
        poll_interval.min(Duration::from_millis(50))
    } else {
        poll_interval
    };

    let buffer_bytes = abort
        .policy
        .as_deref()
        .and_then(|policy| policy.timeouts.as_ref())
        .map_or(RELAY_BUFFER_BYTES, |timeouts| timeouts.buffer_bytes);
    let mut buffer = vec![0_u8; buffer_bytes];
    loop {
        if let Some(outcome) = relay_control(cancellation, abort) {
            return outcome;
        }
        let read = match reader.read(&mut buffer) {
            Ok(0) => return relay_eof(&mut writer, direction, cancellation, abort),
            Ok(read) => {
                progress.read_bytes += read as u64;
                if let Some(policy) = &abort.policy {
                    policy.record_activity();
                }
                read
            }
            Err(error)
                if retry_io(
                    reader.nonblocking_client(),
                    error.kind(),
                    poll_interval,
                    |duration| relay_retry_wait(cancellation, abort, duration),
                ) =>
            {
                continue;
            }
            Err(error) => {
                let outcome = relay_read_error_outcome(direction, &error, cancellation);
                if matches!(outcome, RelayDirectionOutcome::Failed(_)) {
                    abort.record_io(
                        SocksRelayIoStage::Read,
                        direction,
                        SocksRelayOperation::Read,
                        &error,
                        cancellation,
                    );
                }
                return outcome;
            }
        };

        let mut committed = 0;
        while committed < read {
            if let Some(outcome) = relay_control(cancellation, abort) {
                return outcome;
            }
            let chunk_end = if let Some(limiter) = abort
                .policy
                .as_ref()
                .and_then(|p| p.admitted.as_ref()?.rate_limiter())
            {
                if let Ok(taken) = limiter.take_sync_bytes(
                    direction == SocksRelayDirection::Uplink,
                    read - committed,
                    cancellation,
                    abort.policy.as_ref().and_then(|p| p.admitted.as_ref()),
                ) {
                    (committed + taken).min(read)
                } else {
                    if !cancellation.is_cancelled() {
                        abort.abort_sockets();
                    }
                    return RelayDirectionOutcome::Cancelled;
                }
            } else {
                read
            };
            let Some(chunk) = buffer.get(committed..chunk_end) else {
                break;
            };
            let written = writer.write(chunk);
            match written {
                Ok(0) => {
                    return RelayDirectionOutcome::Failed(SocksSessionError::RelayWriteZero {
                        direction,
                    });
                }
                Ok(written) => {
                    progress.committed_bytes += written as u64;
                    if let Some(policy) = &abort.policy {
                        policy.add_committed_bytes(direction, written as u64);
                    }
                    committed += written;
                }
                Err(error)
                    if retry_io(
                        writer.nonblocking_client(),
                        error.kind(),
                        poll_interval,
                        |duration| relay_retry_wait(cancellation, abort, duration),
                    ) => {}
                Err(error) => {
                    abort.record_io(
                        SocksRelayIoStage::Write,
                        direction,
                        SocksRelayOperation::Write,
                        &error,
                        cancellation,
                    );
                    return RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
                        direction,
                        operation: SocksRelayOperation::Write,
                        kind: error.kind(),
                    });
                }
            }
        }
    }
}

#[must_use]
pub fn classify_relay_half_close_error(
    direction: SocksRelayDirection,
    kind: io::ErrorKind,
    control: Option<RelayDirectionOutcome>,
) -> RelayDirectionOutcome {
    control.unwrap_or(RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
        direction,
        operation: SocksRelayOperation::HalfClose,
        kind,
    }))
}

pub(super) fn relay_retry_wait(
    cancellation: &CancellationToken,
    abort: &RelayAbort,
    duration: Duration,
) {
    if relay_control(cancellation, abort).is_none() {
        std::thread::sleep(duration);
    }
}

pub(super) enum RelayReader {
    Client(RelayClientIo),
    Target(EstablishedTcpReadHalf),
}

impl RelayReader {
    pub(super) fn nonblocking_client(&self) -> bool {
        cfg!(windows) && matches!(self, Self::Client(_))
    }
}

impl Read for RelayReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(output),
            Self::Target(reader) => reader.read(output),
        }
    }
}

pub(super) enum RelayWriter {
    Client(RelayClientIo),
    Target(EstablishedTcpWriteHalf),
}

impl RelayWriter {
    pub(super) fn nonblocking_client(&self) -> bool {
        cfg!(windows) && matches!(self, Self::Client(_))
    }

    pub(super) fn close_write(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.close_write(),
            Self::Target(writer) => writer.close_write(),
        }
    }
}

impl Write for RelayWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(input),
            Self::Target(writer) => writer.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Target(writer) => writer.flush(),
        }
    }
}

#[must_use]
pub fn relay_read_error_outcome(
    direction: SocksRelayDirection,
    error: &io::Error,
    _cancellation: &CancellationToken,
) -> RelayDirectionOutcome {
    RelayDirectionOutcome::Failed(SocksSessionError::RelayIo {
        direction,
        operation: SocksRelayOperation::Read,
        kind: error.kind(),
    })
}

pub(super) fn relay_control(
    cancellation: &CancellationToken,
    abort: &RelayAbort,
) -> Option<RelayDirectionOutcome> {
    if cancellation.is_cancelled()
        || abort
            .policy
            .as_ref()
            .is_some_and(|policy| policy.should_cancel())
    {
        if !cancellation.is_cancelled() {
            abort.abort_sockets();
        }
        Some(RelayDirectionOutcome::Cancelled)
    } else if abort.is_aborted() {
        Some(RelayDirectionOutcome::Aborted)
    } else {
        None
    }
}

#[must_use]
pub fn relay_terminal_diagnostic(
    uplink: RelayDirectionOutcome,
    downlink: RelayDirectionOutcome,
    result: &Result<SocksSessionTermination, SocksSessionError>,
) -> &'static str {
    if result.is_err() {
        return "Failed";
    }
    if matches!(result, Ok(SocksSessionTermination::EndOfStream)) {
        return "EndOfStream";
    }
    if matches!(uplink, RelayDirectionOutcome::CancelledIo { .. })
        || matches!(downlink, RelayDirectionOutcome::CancelledIo { .. })
    {
        return "CallerReadCancelledIo";
    }
    if matches!(uplink, RelayDirectionOutcome::Cancelled)
        || matches!(downlink, RelayDirectionOutcome::Cancelled)
    {
        return "DirectCallerCancellation";
    }
    // The legacy final token check can still return Cancelled. Such a terminal
    // without a direction's source observation is explicitly not proven here.
    "UnprovenCallerCancellation"
}

/// Combines uplink and downlink relay outcomes into a single session termination or error.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if either direction failed, panicked, or aborted without
/// completing normally or cancelling.
pub fn classify_relay_outcomes(
    uplink: RelayDirectionOutcome,
    downlink: RelayDirectionOutcome,
    cancellation: &CancellationToken,
) -> Result<SocksSessionTermination, SocksSessionError> {
    for outcome in [uplink, downlink] {
        if let RelayDirectionOutcome::Failed(error) = outcome {
            return Err(error);
        }
    }
    for outcome in [uplink, downlink] {
        if let RelayDirectionOutcome::Panicked(direction) = outcome {
            return Err(SocksSessionError::RelayWorkerPanicked { direction });
        }
    }
    if uplink == RelayDirectionOutcome::Eof && downlink == RelayDirectionOutcome::Eof {
        return Ok(SocksSessionTermination::EndOfStream);
    }
    if cancellation.is_cancelled()
        || matches!(
            uplink,
            RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }
        )
        || matches!(
            downlink,
            RelayDirectionOutcome::Cancelled | RelayDirectionOutcome::CancelledIo { .. }
        )
    {
        return Ok(SocksSessionTermination::Cancelled);
    }
    Err(SocksSessionError::RelayAborted)
}
