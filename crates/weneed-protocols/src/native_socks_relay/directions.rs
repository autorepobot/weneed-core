// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use weneed_reality_server_flight::CancellationToken;

use super::DownlinkBudget;
use super::bind_handshake::DynReportObserver;
use super::policy_session::{ASYNC_SOCKS_RELAY_BUFFER_BYTES, AsyncPolicyMonitor};
use crate::native_socks_transport::{
    NativeFrontendReport, NativeSocksRead, NativeSocksWrite,
};
use crate::socks_async_session::{
    AsyncSocksDirectionCounters, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

#[cfg(test)]
mod flush_tests;
#[cfg(test)]
mod ready_tests;
mod stop;

/// A packet carrier without request FIN cannot complete a remote TCP
/// half-close. After all POSTs settle, keep reading responses while they
/// make progress. Bound an idle wait independently of a long-lived GET.
pub(super) struct PostDrain {
    start: CancellationToken,
    limit: std::time::Duration,
    reading: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
impl PostDrain {
    pub(super) fn new(policy: Option<&Arc<AsyncPolicyMonitor>>) -> Self {
        // A local write EOF says nothing about the remote reply. Use the
        // effective download policy after the last POST, independently of
        // the server's limit for POSTs arriving after the GET has ended.
        let limit = policy
            .and_then(|p| p.timeouts.as_ref())
            .and_then(|timeouts| timeouts.downlink_only)
            .unwrap_or_else(|| {
                std::time::Duration::from_secs(
                    weneed_config_adapter::NativePolicyValues::default().downlink_only_secs,
                )
            });
        Self { start: CancellationToken::new(), limit, reading: false.into() }
    }

    pub(super) fn waiting_for_response(&self) -> bool {
        self.reading.load(std::sync::atomic::Ordering::Acquire) && self.start.is_cancelled()
    }

    pub(super) fn start(&self) {
        self.start.cancel();
    }
}

impl PostDrain {
    fn reading(&self) -> WaitingForGet<'_> {
        self.reading.store(true, std::sync::atomic::Ordering::Release);
        WaitingForGet(self)
    }

    async fn idle(&self) {
        self.start.cancelled().await;
        tokio::time::sleep(self.limit).await;
    }
}

// Only an idle response read owns the transport timeout. Pacing, writes,
// flushing and shutdown are still bounded by the host policy.
struct WaitingForGet<'a>(&'a PostDrain);

impl Drop for WaitingForGet<'_> {
    fn drop(&mut self) {
        self.0.reading.store(false, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UploadStopPolicy {
    StopAdmissions,
    DrainOwned,
    IdleAfterResponse(std::time::Duration),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UploadReadEnd {
    FrontendEof,
    Stopped,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum DirectionRelayError {
    Cancelled(SocksSessionError),
    Session(SocksSessionError),
}

impl DirectionRelayError {
    pub(super) fn into_session_error(self) -> SocksSessionError {
        match self {
            Self::Cancelled(error) | Self::Session(error) => error,
        }
    }
}

/// Walks the error source chain for a typed transport cancellation marker.
/// Plain text lookalikes or real I/O errors followed by cancellation return false.
pub(super) fn is_typed_transport_cancellation(error: &io::Error) -> bool {
    for source in crate::vless_raw_state::io_error_chain(error) {
        if source.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>() {
            return true;
        }
        #[cfg(feature = "transport-ws")]
        if source.is::<crate::ws_transport::WsCancelled>() {
            return true;
        }
    }
    false
}

pub(super) fn classify_upstream_error(
    error: &io::Error,
    session_error: SocksSessionError,
) -> DirectionRelayError {
    // A raw response read can observe cancellation inside the same poll
    // after the relay's outer cancellation branch returned Pending. Only
    // that typed result is evidence. Header errors also cancel on cleanup.
    #[cfg(feature = "transport-xhttp")]
    if error.kind() == io::ErrorKind::ConnectionAborted
        && let Some(failure) = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<crate::vless_raw_state::VlessRawFailure>())
        && failure.phase == crate::vless_raw_state::VlessRawPhase::ResponseHeader
        && failure.kind == crate::vless_raw_state::VlessRawFailureKind::Cancelled
    {
        return DirectionRelayError::Cancelled(session_error);
    }
    if is_typed_transport_cancellation(error) {
        DirectionRelayError::Cancelled(session_error)
    } else {
        DirectionRelayError::Session(session_error)
    }
}

#[derive(Clone, Copy)]
pub(super) struct UploadRelayControl<'a> {
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub stop_reads: Option<&'a CancellationToken>,
    pub policy: UploadStopPolicy,
    pub monitor: Option<&'a Arc<AsyncPolicyMonitor>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "One explicit stop policy and one-shot first-payload deadline share the upload admission transaction"
)]
pub(super) async fn relay_upload_with_policy_and_monitor<W: NativeSocksWrite>(
    client: &mut (dyn AsyncRead + Unpin + Send),
    writer: &mut W,
    initial_payload: &[u8],
    counters: &mut AsyncSocksDirectionCounters,
    pipeline_committed: &mut usize,
    control: UploadRelayControl<'_>,
) -> Result<UploadReadEnd, DirectionRelayError> {
    let UploadRelayControl {
        observer,
        stop_reads,
        policy,
        monitor,
    } = control;
    #[cfg(feature = "transport-mkcp")]
    let peer_stop = writer.peer_upload_stop();
    #[cfg(not(feature = "transport-mkcp"))]
    let peer_stop: Option<CancellationToken> = None;
    let stop = stop::UploadStop {
        response: stop_reads,
        peer: peer_stop.as_ref(),
        policy,
    };
    let stop_additional = || stop.stop_additional_reads();
    counters.read_bytes = initial_payload.len() as u64;
    counters.buffered_bytes_peak = initial_payload.len();
    while *pipeline_committed < initial_payload.len() {
        if stop.write_withdrawn() {
            return Ok(UploadReadEnd::Stopped);
        }
        let Some(remaining) = initial_payload.get(*pipeline_committed..) else {
            break;
        };
        let count = match writer.write(remaining).await {
            Ok(count) => count,
            #[cfg(feature = "transport-mkcp")]
            Err(error) if crate::mkcp::is_peer_write_closed(&error) => {
                return Ok(UploadReadEnd::Stopped);
            }
            Err(error) => {
                capture_write_failure(counters, SocksRelayDirection::Uplink, remaining.len(), &error);
                return Err(classify_upstream_error(
                    &error,
                    SocksSessionError::InitialPayloadWrite {
                        committed: *pipeline_committed,
                        kind: error.kind(),
                    },
                ));
            }
        };
        if count == 0 {
            return Err(DirectionRelayError::Session(
                SocksSessionError::InitialPayloadWriteZero {
                    committed: *pipeline_committed,
                },
            ));
        }
        counters.writes += 1;
        counters.partial_writes += u64::from(count < remaining.len());
        counters.committed_bytes += count as u64;
        if let Some(m) = monitor {
            m.add_uplink_bytes(count as u64);
        }
        *pipeline_committed += count;
        first_application(counters, SocksRelayDirection::Uplink, observer);
    }
    let buf_len = monitor.map_or(ASYNC_SOCKS_RELAY_BUFFER_BYTES, |m| m.relay_buffer_bytes());
    let mut buffer = vec![0_u8; buf_len];
    let mut reads = crate::relay_read::RelayRead::default();
    reads.set_pacing(SocksRelayDirection::Uplink, monitor.and_then(|m| m.rate_limiter()));
    let mut first_payload_wait = if initial_payload.is_empty() {
        writer.first_payload_wait()
    } else {
        None
    };
    loop {
        let preferred = writer.preferred_write_chunk();
        reads.align(preferred);
        let read_cap = weneed_platform_net::aligned_read_len(buf_len, preferred);
        let Some(read_buf) = buffer.get_mut(..read_cap) else {
            return Ok(UploadReadEnd::FrontendEof);
        };
        let count = if let Some(wait) = first_payload_wait.take() {
            tokio::select! {
                biased;
                () = stop.wait_for_input_stop() => return Ok(UploadReadEnd::Stopped),
                result = read_socket(
                    client, read_buf, &mut reads, &mut counters.pending_reads, observer, &stop_additional,
                ) => result,
                () = tokio::time::sleep(wait) => {
                    writer.write(&[]).await.map_err(|error| {
                        capture_write_failure(counters, SocksRelayDirection::Uplink, 0, &error);
                        classify_upstream_error(
                            &error,
                            relay_error(
                                SocksRelayDirection::Uplink,
                                SocksRelayOperation::Write,
                                &error,
                            ),
                        )
                    })?;
                    continue;
                },
            }
        } else {
            tokio::select! {
                biased;
                () = stop.wait_for_input_stop() => return Ok(UploadReadEnd::Stopped),
                result = read_socket(
                    client, read_buf, &mut reads, &mut counters.pending_reads, observer, &stop_additional,
                ) => result,
            }
        }
        .map_err(|error| {
            DirectionRelayError::Session(relay_error(
                SocksRelayDirection::Uplink,
                SocksRelayOperation::Read,
                &error,
            ))
        })?;
        counters.reads += 1;
        if count == 0 {
            return Ok(UploadReadEnd::FrontendEof);
        }
        counters.read_bytes += count as u64;
        counters.buffered_bytes_peak = counters.buffered_bytes_peak.max(count);
        counters.partial_reads += u64::from(count < read_cap);
        if let Some(m) = monitor {
            m.record_activity();
            if let Some(rl) = m.rate_limiter() {
                let no_cancel = CancellationToken::new();
                tokio::select! {
                    biased;
                    () = stop.wait_for_write_stop() => return Ok(UploadReadEnd::Stopped),
                    r = rl.consume_upload_bytes(count, &no_cancel) => {
                        if r.is_err() {
                            return Ok(UploadReadEnd::Stopped);
                        }
                    }
                }
            }
        }
        let mut committed = 0;
        while committed < count {
            if stop.write_withdrawn() {
                return Ok(UploadReadEnd::Stopped);
            }
            let Some(chunk) = buffer.get(committed..count) else {
                break;
            };
            let written = match writer.write(chunk).await {
                Ok(written) => written,
                #[cfg(feature = "transport-mkcp")]
                Err(error) if crate::mkcp::is_peer_write_closed(&error) => {
                    return Ok(UploadReadEnd::Stopped);
                }
                Err(error) => {
                    capture_write_failure(counters, SocksRelayDirection::Uplink, chunk.len(), &error);
                    return Err(classify_upstream_error(
                        &error,
                        relay_error(
                            SocksRelayDirection::Uplink,
                            SocksRelayOperation::Write,
                            &error,
                        ),
                    ));
                }
            };
            if written == 0 {
                return Err(DirectionRelayError::Session(
                    SocksSessionError::RelayWriteZero {
                        direction: SocksRelayDirection::Uplink,
                    },
                ));
            }
            counters.writes += 1;
            counters.partial_writes += u64::from(written < count - committed);
            counters.committed_bytes += written as u64;
            if let Some(m) = monitor {
                m.record_activity();
                m.add_uplink_bytes(written as u64);
            }
            committed += written;
            first_application(counters, SocksRelayDirection::Uplink, observer);
        }
    }
}

/// Relays download bytes from the upstream SOCKS reader into the client writer.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if reading from upstream or writing to the client fails.
pub async fn relay_download<I, O, R: NativeSocksRead>(
    reader: &mut R,
    client: &mut I,
    counters: &mut AsyncSocksDirectionCounters,
    observer: &O,
) -> Result<(), SocksSessionError>
where
    I: AsyncWrite + Unpin + Send,
    O: AsyncSocksSessionObserver + ?Sized,
{
    relay_download_with_policy_dyn(
        reader,
        client,
        counters,
        observer.as_dyn_observer(),
        None,
        None,
        DownlinkBudget::default(),
    )
        .await
        .map(|_| ())
        .map_err(DirectionRelayError::into_session_error)
}

/// Relays download bytes from upstream to the client while applying an optional policy monitor.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if reading from upstream or writing to the client fails.
pub async fn relay_download_with_policy<I, O, R: NativeSocksRead>(
    reader: &mut R,
    client: &mut I,
    counters: &mut AsyncSocksDirectionCounters,
    observer: &O,
    monitor: Option<&Arc<AsyncPolicyMonitor>>,
) -> Result<(), SocksSessionError>
where
    I: AsyncWrite + Unpin + Send,
    O: AsyncSocksSessionObserver + ?Sized,
{
    relay_download_with_policy_dyn(
        reader,
        client,
        counters,
        observer.as_dyn_observer(),
        monitor,
        None,
        DownlinkBudget::default(),
    )
    .await
    .map(|_| ())
    .map_err(DirectionRelayError::into_session_error)
}

pub(super) async fn relay_download_with_policy_dyn<R: NativeSocksRead>(
    reader: &mut R,
    client: &mut (dyn AsyncWrite + Unpin + Send),
    counters: &mut AsyncSocksDirectionCounters,
    observer: &dyn AsyncSocksSessionObserver,
    monitor: Option<&Arc<AsyncPolicyMonitor>>,
    post_drain: Option<&PostDrain>,
    mut client_budget: DownlinkBudget,
) -> Result<Option<Instant>, DirectionRelayError> {
    let buf_len = monitor.map_or(ASYNC_SOCKS_RELAY_BUFFER_BYTES, |m| m.relay_buffer_bytes());
    let read_cap = weneed_platform_net::aligned_read_len(buf_len, client_budget.preferred());
    let mut buffer = vec![0_u8; read_cap];
    // An account can become limited while the read is pending. Keep the
    // existing flush barrier before every potentially blocking token wait.
    let rate_limited = monitor.is_some_and(|m| m.rate_limiter().is_some());
    let mut dirty = false;
    loop {
        // Only an idle GET read can expire. Already received bytes still
        // have to reach the frontend, including on a backpressured writer.
        let limit = client_budget.next_limit(read_cap);
        let (dst, _) = buffer.split_at_mut(limit);
        let next = async {
            match post_drain {
                Some(wait) => tokio::select! {
                    biased;
                    read = reader.read(dst) => Some(read),
                    () = wait.idle() => None,
                },
                None => Some(reader.read(dst).await),
            }
        };
        let Some(read) =
            next_download(next, client, counters, observer, dirty, rate_limited, post_drain).await?
        else {
            return Ok(None);
        };
        let count = read.map_err(|error| {
            classify_upstream_error(
                &error,
                relay_error(
                    SocksRelayDirection::Downlink,
                    SocksRelayOperation::Read,
                    &error,
                ),
            )
        })?;
        if count > limit {
            return Err(DirectionRelayError::Session(relay_error(
                SocksRelayDirection::Downlink,
                SocksRelayOperation::Read,
                &io::Error::new(io::ErrorKind::InvalidData, "read exceeded the offered buffer"),
            )));
        }
        counters.reads += 1;
        if count == 0 {
            return Ok(Some(Instant::now()));
        }
        counters.read_bytes += count as u64;
        counters.buffered_bytes_peak = counters.buffered_bytes_peak.max(count);
        counters.partial_reads += u64::from(count < limit);
        if let Some(m) = monitor {
            m.record_activity();
            if let Some(rl) = m.rate_limiter() {
                let no_cancel = CancellationToken::new();
                let _ = rl.consume_download_bytes(count, &no_cancel).await;
            }
        }
        let mut committed = 0;
        while committed < count {
            let Some(chunk) = buffer.get(committed..count) else {
                break;
            };
            let written = write_socket(client, chunk, &mut counters.pending_writes, observer)
                .await
                .map_err(|error| {
                    capture_write_failure(
                        counters,
                        SocksRelayDirection::Downlink,
                        chunk.len(),
                        &error,
                    );
                    DirectionRelayError::Session(relay_error(
                        SocksRelayDirection::Downlink,
                        SocksRelayOperation::Write,
                        &error,
                    ))
                })?;
            if written == 0 {
                return Err(DirectionRelayError::Session(
                    SocksSessionError::RelayWriteZero {
                        direction: SocksRelayDirection::Downlink,
                    },
                ));
            }
            counters.writes += 1;
            counters.partial_writes += u64::from(written < count - committed);
            counters.committed_bytes += written as u64;
            if let Some(m) = monitor {
                m.record_activity();
                m.add_downlink_bytes(written as u64);
            }
            committed += written;
            first_application(counters, SocksRelayDirection::Downlink, observer);
        }
        dirty = true;
    }
}

// A ready read continues the transfer without a per-chunk flush barrier.
// Before waiting on input, rate limiting, EOF or a graceful stop, drive
// any accepted suffix to completion. Never drop a partially polled read.
async fn next_download(
    read: impl Future<Output = Option<io::Result<usize>>> + Send,
    client: &mut (dyn AsyncWrite + Unpin + Send),
    counters: &mut AsyncSocksDirectionCounters,
    observer: &dyn AsyncSocksSessionObserver,
    dirty: bool,
    rate_limited: bool,
    post_drain: Option<&PostDrain>,
) -> Result<Option<io::Result<usize>>, DirectionRelayError> {
    if !dirty {
        let _reading = post_drain.map(PostDrain::reading);
        return Ok(read.await);
    }
    tokio::pin!(read);
    let mut terminal = None;
    let mut reading = None;
    let mut guard = Some(SocketPending {
        observer,
        write: true,
        active: false,
    });
    poll_fn(|cx| {
        let Some(wait) = guard.as_mut() else {
            return read.as_mut().poll(cx).map(Ok);
        };
        // A blocked flush can consume a read wake. If it finishes on a
        // later poll we must check the same read again on that turn.
        let check_input = !rate_limited && !wait.active;
        if check_input {
            match read.as_mut().poll(cx) {
                Poll::Ready(Some(Ok(n))) if n != 0 => return Poll::Ready(Ok(Some(Ok(n)))),
                Poll::Ready(done) => terminal = Some(done),
                Poll::Pending => {}
            }
        }
        match Pin::new(&mut *client).poll_flush(cx) {
            Poll::Pending => {
                wait.started(&mut counters.pending_writes);
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => {
                capture_write_failure(counters, SocksRelayDirection::Downlink, 0, &error);
                return Poll::Ready(Err(DirectionRelayError::Session(relay_error(
                    SocksRelayDirection::Downlink,
                    SocksRelayOperation::Write,
                    &error,
                ))));
            }
            Poll::Ready(Ok(())) => {}
        }
        drop(guard.take());
        if let Some(done) = terminal.take() {
            return Poll::Ready(Ok(done));
        }
        if let Some(wait) = post_drain {
            reading.get_or_insert_with(|| wait.reading());
        }
        if check_input {
            // An immediate flush leaves the initial read notification armed.
            return Poll::Pending;
        }
        read.as_mut().poll(cx).map(Ok)
    })
    .await
}

fn capture_write_failure(
    counters: &mut AsyncSocksDirectionCounters,
    direction: SocksRelayDirection,
    offered: usize,
    error: &io::Error,
) {
    if counters.first_write_failure.is_none() {
        counters.first_write_failure = Some(crate::socks_async_session::AsyncSocksWriteFailure {
            kind: error.kind(),
            offered,
            committed_before: counters.committed_bytes,
        });
        crate::socks_relay_error_observation::observe(direction, error);
    }
}

pub(super) fn first_application(
    counters: &mut AsyncSocksDirectionCounters,
    direction: SocksRelayDirection,
    observer: &dyn AsyncSocksSessionObserver,
) {
    if counters.first_committed.is_none() {
        let at = Instant::now();
        counters.first_committed = Some(at);
        observer.observe(
            AsyncSocksSessionEvent::FirstApplicationCommitted(direction),
            at,
        );
    }
}

pub(super) struct SocketPending<'a> {
    pub(super) observer: &'a dyn AsyncSocksSessionObserver,
    pub(super) write: bool,
    pub(super) active: bool,
}
impl SocketPending<'_> {
    pub(super) fn started(&mut self, count: &mut usize) {
        if !self.active {
            self.active = true;
            *count += 1;
            self.observer.observe(
                if self.write {
                    AsyncSocksSessionEvent::RelaySocketWritePendingStarted
                } else {
                    AsyncSocksSessionEvent::RelaySocketReadPendingStarted
                },
                Instant::now(),
            );
        }
    }
}
impl Drop for SocketPending<'_> {
    fn drop(&mut self) {
        if self.active {
            self.observer.observe(
                if self.write {
                    AsyncSocksSessionEvent::RelaySocketWritePendingFinished
                } else {
                    AsyncSocksSessionEvent::RelaySocketReadPendingFinished
                },
                Instant::now(),
            );
        }
    }
}

async fn read_socket(
    client: &mut (dyn AsyncRead + Unpin + Send),
    output: &mut [u8],
    reads: &mut crate::relay_read::RelayRead,
    pending: &mut usize,
    observer: &dyn AsyncSocksSessionObserver,
    stop_additional: &(impl Fn() -> bool + Sync),
) -> io::Result<usize> {
    loop {
        let result = {
            let mut guard = SocketPending {
                observer,
                write: false,
                active: false,
            };
            poll_fn(|cx| {
                let result = reads.poll_read(client, output, cx, stop_additional);
                if result.is_pending() {
                    guard.started(pending);
                }
                result
            })
            .await
        };
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                tokio::task::yield_now().await;
            }
            result => return result,
        }
    }
}

pub(super) async fn write_socket(
    client: &mut (dyn AsyncWrite + Unpin + Send),
    input: &[u8],
    pending: &mut usize,
    observer: &dyn AsyncSocksSessionObserver,
) -> io::Result<usize> {
    loop {
        let result = {
            let mut guard = SocketPending {
                observer,
                write: true,
                active: false,
            };
            poll_fn(
                |context| match Pin::new(&mut *client).poll_write(context, input) {
                    Poll::Pending => {
                        guard.started(pending);
                        Poll::Pending
                    }
                    Poll::Ready(result) => Poll::Ready(result),
                },
            )
            .await
        };
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                tokio::task::yield_now().await;
            }
            result => return result,
        }
    }
}

pub(super) fn relay_error(
    direction: SocksRelayDirection,
    operation: SocksRelayOperation,
    error: &io::Error,
) -> SocksSessionError {
    SocksSessionError::RelayIo {
        direction,
        operation,
        kind: error.kind(),
    }
}

pub(super) fn observe_cancellation_dyn(
    report: &mut dyn DynReportObserver,
    observer: &dyn AsyncSocksSessionObserver,
    admitted_at: Instant,
) {
    let at = Instant::now();
    if report.dyn_observe(
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    ) {
        observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    }
}

pub fn observe_cancellation<
    O: AsyncSocksSessionObserver + ?Sized,
    P: NativeFrontendReport,
>(
    report: &mut P,
    observer: &O,
    admitted_at: Instant,
) {
    observe_cancellation_at(report, observer, admitted_at, Instant::now());
}

pub fn observe_cancellation_at<
    O: AsyncSocksSessionObserver + ?Sized,
    P: NativeFrontendReport,
>(
    report: &mut P,
    observer: &O,
    admitted_at: Instant,
    at: Instant,
) {
    if report.observe(
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    ) {
        observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless_raw_state::NetworkPathLeaseInvalidated;

    #[test]
    fn path_lease_invalidation_is_cancellation_but_text_is_not_proof() {
        let typed = io::Error::new(io::ErrorKind::ConnectionAborted, NetworkPathLeaseInvalidated);
        let session_error = relay_error(
            SocksRelayDirection::Downlink,
            SocksRelayOperation::Read,
            &typed,
        );
        assert!(matches!(
            classify_upstream_error(&typed, session_error),
            DirectionRelayError::Cancelled(_)
        ));

        let lookalike = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "network path lease invalidated",
        );
        let session_error = relay_error(
            SocksRelayDirection::Downlink,
            SocksRelayOperation::Read,
            &lookalike,
        );
        assert!(matches!(
            classify_upstream_error(&lookalike, session_error),
            DirectionRelayError::Session(_)
        ));
    }
}
