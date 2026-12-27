// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use tokio::io::AsyncWriteExt;
#[cfg(feature = "experimental-vless-raw-async")]
use tokio::net::TcpStream;
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::SocksReplyCode;

use super::DownlinkBudget;
use super::bind_handshake::{SocksReplyContext, commit_reply_io_dyn};
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use super::directions::{UploadReadEnd, classify_upstream_error, relay_error};
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use super::directions::{
    DirectionRelayError, UploadRelayControl, relay_download_with_policy_dyn,
    relay_upload_with_policy_and_monitor,
};
use super::directions::{is_typed_transport_cancellation, observe_cancellation_at};
use super::policy_session::AsyncPolicyMonitor;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use super::supervision::{RelayExit, supervise};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
    StreamingRelayReport,
};
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::SocksReplyVersion;
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

/// Type-erased split client stream halves and local address for SOCKS streaming relays.
pub struct SplitClientIo<'a> {
    pub reader: &'a mut (dyn AsyncRead + Unpin + Send),
    pub writer: &'a mut (dyn AsyncWrite + Unpin + Send),
    pub local_addr: std::net::SocketAddr,
}

/// Shared admission timestamp, cancellation, observer, and optional policy monitor for SOCKS relays.
#[derive(Clone, Copy)]
pub struct SocksRelayContext<'a> {
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub policy: Option<&'a Arc<AsyncPolicyMonitor>>,
}

/// Shared reply and relay context for serving an established upstream session.
#[derive(Clone, Copy)]
pub struct SocksServeContext<'a> {
    pub reply_version: SocksReplyVersion,
    pub skip_connect_reply: bool,
    pub deadline: Instant,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub policy: Option<&'a Arc<AsyncPolicyMonitor>>,
}

impl<'a> SocksServeContext<'a> {
    #[must_use]
    pub const fn reply_context(self) -> SocksReplyContext<'a> {
        SocksReplyContext {
            deadline: self.deadline,
            admitted_at: self.admitted_at,
            cancellation: self.cancellation,
            observer: self.observer,
        }
    }

    #[must_use]
    pub const fn relay_context(self) -> SocksRelayContext<'a> {
        SocksRelayContext {
            admitted_at: self.admitted_at,
            cancellation: self.cancellation,
            observer: self.observer,
            policy: self.policy,
        }
    }
}


/// Commits the SOCKS success reply and relays a streaming session without a policy monitor.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if replying, relaying either direction, or closing upstream fails.
#[cfg(feature = "experimental-vless-raw-async")]
pub async fn serve_stream_ready<R, W, P>(
    client: &mut TcpStream,
    reader: R,
    writer: W,
    initial_payload: Vec<u8>,
    ctx: SocksServeContext<'_>,
    report: &mut P,
) -> Result<P::End, SocksSessionError>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
    P: StreamingRelayReport<W>,
{
    let local_addr = client
        .local_addr()
        .map_err(|error| SocksSessionError::LocalAddress { kind: error.kind() })?;
    let (mut client_reader, mut client_writer) = client.split();
    serve_stream_ready_with_policy_dyn(
        SplitClientIo {
            reader: &mut client_reader,
            writer: &mut client_writer,
            local_addr,
        },
        reader,
        writer,
        initial_payload,
        ctx,
        report,
    )
    .await
}

/// Relays a streaming session over type-erased client I/O and observer handles.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if replying, relaying either direction, or closing upstream fails.
pub async fn serve_stream_ready_with_policy_dyn<R, W, P>(
    client: SplitClientIo<'_>,
    reader: R,
    writer: W,
    initial_payload: Vec<u8>,
    ctx: SocksServeContext<'_>,
    report: &mut P,
) -> Result<P::End, SocksSessionError>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
    P: StreamingRelayReport<W>,
{
    serve_stream_ready_with_policy_dyn_aligned(
        client,
        reader,
        writer,
        initial_payload,
        ctx,
        report,
        DownlinkBudget::default(),
    )
    .await
}

/// Relays a streaming session over type-erased client I/O with an optional aligned downlink read size.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if replying, relaying either direction, or closing upstream fails.
pub async fn serve_stream_ready_with_policy_dyn_aligned<R, W, P>(
    client: SplitClientIo<'_>,
    mut reader: R,
    mut writer: W,
    initial_payload: Vec<u8>,
    ctx: SocksServeContext<'_>,
    report: &mut P,
    client_budget: DownlinkBudget,
) -> Result<P::End, SocksSessionError>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
    P: StreamingRelayReport<W>,
{
    report.record_protocol_id(writer.session_id());
    let replied_ok = if ctx.skip_connect_reply {
        Ok(true)
    } else {
        commit_reply_io_dyn(
            client.writer,
            client.local_addr,
            ctx.reply_version,
            SocksReplyCode::Succeeded,
            ctx.reply_context(),
            report,
        )
        .await
    };
    let result = match replied_ok {
        Ok(true) => {
            relay_streaming_directions_with_policy_dyn_aligned(
                client.reader,
                client.writer,
                &mut reader,
                &mut writer,
                &initial_payload,
                ctx.relay_context(),
                report,
                client_budget,
            )
            .await
        }
        Ok(false) => Ok(P::cancelled()),
        Err(error) => Err(error),
    };
    close_ready_dyn(&mut writer, result, ctx.observer, report, ctx.admitted_at).await
}

/// The concrete writer joins its own session owners under its existing close
/// authority. Partial replies, direction failures and cancellation all reach
/// this same cleanup; an earlier error retains precedence over close failure.
///
/// # Errors
///
/// Returns the prior [`SocksSessionError`] if `result` was `Err`, or a half-close relay I/O error
/// if closing `writer` fails.
pub async fn close_ready<W, P, O>(
    writer: &mut W,
    result: Result<P::End, SocksSessionError>,
    observer: &O,
    report: &mut P,
    admitted_at: Instant,
) -> Result<P::End, SocksSessionError>
where
    W: NativeSocksWrite,
    P: CaptureNativeWrite<W>,
    O: AsyncSocksSessionObserver + ?Sized,
{
    close_ready_dyn(writer, result, observer.as_dyn_observer(), report, admitted_at).await
}

pub(super) async fn close_ready_dyn<W, P>(
    writer: &mut W,
    result: Result<P::End, SocksSessionError>,
    observer: &dyn AsyncSocksSessionObserver,
    report: &mut P,
    admitted_at: Instant,
) -> Result<P::End, SocksSessionError>
where
    W: NativeSocksWrite,
    P: CaptureNativeWrite<W>,
{
    let cancelled = result.as_ref().is_ok_and(P::is_cancelled);
    if cancelled || result.is_err() {
        writer.skip_graceful_close();
    }
    let close_started = Instant::now();
    let closed = writer.close_session().await;
    let at = Instant::now();
    report.set_close_duration(at.saturating_duration_since(close_started));
    report.observe(AsyncSocksSessionEvent::CloseFinished, at, admitted_at);
    report.set_close_error(
        closed
            .as_ref()
            .err()
            .filter(|error| !cancelled && !is_typed_transport_cancellation(error))
            .map(io::Error::kind),
    );
    if let Some(submitted_at) = report.capture_write(writer, admitted_at) {
        observer.observe(
            AsyncSocksSessionEvent::FirstApplicationSubmitted,
            submitted_at,
        );
    }
    observer.observe(AsyncSocksSessionEvent::CloseFinished, at);
    match (result, closed) {
        (Err(error), _) => Err(error),
        (Ok(termination), _) if cancelled => Ok(termination),
        (Ok(termination), Ok(())) => Ok(termination),
        (Ok(_), Err(error)) if is_typed_transport_cancellation(&error) => {
            observe_cancellation_at(report, observer, admitted_at, at);
            Ok(P::cancelled())
        }
        (Ok(_), Err(error)) => Err(SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Uplink,
            operation: SocksRelayOperation::HalfClose,
            kind: error.kind(),
        }),
    }
}

/// Relays bidirectional streaming traffic over split client halves without a policy monitor.
/// Relays bidirectional streaming traffic over type-erased client halves with an optional policy monitor.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if either relay direction or completion drain fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Type-erased client I/O and observer collapse Cartesian monomorphization"
)]
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub async fn relay_streaming_directions_with_policy_dyn<R, W, P>(
    client_reader: &mut (dyn AsyncRead + Unpin + Send),
    client_writer: &mut (dyn AsyncWrite + Unpin + Send),
    reader: &mut R,
    writer: &mut W,
    initial_payload: &[u8],
    ctx: SocksRelayContext<'_>,
    report: &mut P,
) -> Result<P::End, SocksSessionError>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
    P: StreamingRelayReport<W>,
{
    relay_streaming_directions_with_policy_dyn_aligned(
        client_reader,
        client_writer,
        reader,
        writer,
        initial_payload,
        ctx,
        report,
        DownlinkBudget::default(),
    )
    .await
}

/// Relays bidirectional streaming traffic over type-erased client halves with an optional
/// aligned downlink read chunk size.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if either relay direction or completion drain fails.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Type-erased client I/O and observer collapse Cartesian monomorphization"
)]
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub async fn relay_streaming_directions_with_policy_dyn_aligned<R, W, P>(
    client_reader: &mut (dyn AsyncRead + Unpin + Send),
    client_writer: &mut (dyn AsyncWrite + Unpin + Send),
    reader: &mut R,
    writer: &mut W,
    initial_payload: &[u8],
    ctx: SocksRelayContext<'_>,
    report: &mut P,
    client_budget: DownlinkBudget,
) -> Result<P::End, SocksSessionError>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
    P: StreamingRelayReport<W>,
{
    let SocksRelayContext {
        admitted_at,
        cancellation,
        observer,
        policy,
    } = ctx;
    let mut upload_eof_at = None;
    let mut upload_end = None;
    let mut downlink_eof_at = None;
    let mut upload_finishing = false;
    let completion = super::completion::Completion::new(writer, policy);
    let (mut result, mut cancelled_at, idle_end) = {
        let counters = report.counters_mut();
        let (stop_reads, upload_policy) = completion.upload_control();
        let upload = async {
            let end = relay_upload_with_policy_and_monitor(
                client_reader,
                writer,
                initial_payload,
                &mut counters.uplink,
                &mut counters.pipeline_committed,
                UploadRelayControl {
                    observer,
                    stop_reads,
                    policy: upload_policy,
                    monitor: policy,
                },
            )
            .await?;
            upload_finishing = true;
            if end == UploadReadEnd::FrontendEof {
                upload_eof_at = Some(Instant::now());
                let limit = completion.upload_eof();
                if let Some(p) = policy && completion.post_drain().is_none() {
                    p.record_eof_with_transport_budget(SocksRelayDirection::Uplink, limit);
                }
            }
            upload_end = Some(writer.finish_upload().await.map_err(|error| {
                classify_upstream_error(
                    &error,
                    relay_error(
                        SocksRelayDirection::Uplink,
                        SocksRelayOperation::HalfClose,
                        &error,
                    ),
                )
            })?);
            if let Some(wait) = completion.post_drain() {
                wait.start();
                if let Some(monitor) = policy && upload_eof_at.is_some() {
                    // The response-only interval starts after the last POST settles.
                    monitor.record_eof(SocksRelayDirection::Uplink);
                }
            }
            Ok::<(), DirectionRelayError>(())
        };
        let download = async {
            downlink_eof_at = relay_download_with_policy_dyn(
                reader,
                client_writer,
                &mut counters.downlink,
                observer,
                policy,
                completion.post_drain(),
                client_budget,
            )
            .await?;
            if let Some(at) = downlink_eof_at {
                let transport_budget = completion.response_eof();
                if let Some(p) = policy {
                    p.record_eof_with_transport_budget(SocksRelayDirection::Downlink, transport_budget);
                }
                observer.observe(AsyncSocksSessionEvent::DownlinkEofObserved, at);
            }
            client_writer.shutdown().await.map_err(|error| {
                DirectionRelayError::Session(relay_error(
                    SocksRelayDirection::Downlink,
                    SocksRelayOperation::HalfClose,
                    &error,
                ))
            })?;
            Ok::<(), DirectionRelayError>(())
        };
        let policy_expired = async {
            if let Some(p) = policy {
                p.wait_for_relay(observer, || completion.waiting_for_response()).await
            } else {
                std::future::pending().await
            }
        };
        // Keep the concrete transfer state in this frame. Moving both
        // large futures into a nested async function duplicates storage.
        let deadline = completion.expired();
        tokio::pin!(deadline, policy_expired, upload, download);
        // Read the suffix permission while the pending upload guard still
        // owns it. Both pinned futures then drop before the final read.
        match supervise(cancellation, deadline, policy_expired, upload, download).await {
            RelayExit::Closed => (Ok(P::streaming_closed()), None, None),
            RelayExit::Failed(error) => (Err(error), None, None),
            RelayExit::DrainExpired => (Err(streaming_close_timeout()), None, None),
            RelayExit::Cancelled(at) => (Ok(P::cancelled()), Some(at), None),
            RelayExit::UploadIdleAfterResponse(at) => {
                let suffix = super::idle_end::IdleEnd::new(
                    observer.pending_request_end_budget(), completion.suffix_limit(),
                );
                (Ok(P::cancelled()), Some(at), suffix)
            }
        }
    };
    if let Some(ending) = idle_end
        && downlink_eof_at.is_some()
        && !upload_finishing
    {
        let counters = report.counters_mut();
        if counters.pipeline_committed == initial_payload.len()
            && counters.uplink.read_bytes == counters.uplink.committed_bytes
        {
            match ending.finish(ctx, client_reader, writer).await {
                Ok(Some((submitted, confirmed_eof))) => {
                    upload_end = Some(submitted);
                    if let Some(at) = confirmed_eof {
                        upload_eof_at = Some(at);
                        cancelled_at = None;
                        result = Ok(P::streaming_closed());
                    }
                }
                Ok(None) => {}
                Err(error) => result = Err(error),
            }
        }
    }
    // Preserve an observed EOF even when upload-end submission later failed.
    if let Some(at) = upload_eof_at {
        report.upload_eof(at, admitted_at);
    }
    if let Some(observation) = upload_end {
        report.upload_finished(observation, admitted_at);
    }
    if let Some(at) = cancelled_at {
        observe_cancellation_at(report, observer, admitted_at, at);
    }
    let at = Instant::now();
    report.finish_relay(downlink_eof_at, at, admitted_at);
    observer.observe(AsyncSocksSessionEvent::RelayFinished, at);
    result
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub(super) fn streaming_close_timeout() -> SocksSessionError {
    relay_error(
        SocksRelayDirection::Uplink,
        SocksRelayOperation::HalfClose,
        &io::Error::new(
            io::ErrorKind::TimedOut,
            "transport completion drain budget expired",
        ),
    )
}
