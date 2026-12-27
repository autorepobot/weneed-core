// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Buf, Bytes, CACHE_CONTROL, CONTENT_TYPE, CancellationToken, Duration, Error, HeaderMap,
    HeaderValue, LEGACY_PADDING_CHUNK, LEGACY_TRANSFER_CHUNK_BYTES, LegacySessionControl, Response,
    SendResponse, StatusCode, X_ACCEL_BUFFERING, XhttpH2LegacyDispatchError,
    XhttpH2LegacySessionLease, XhttpSessionRegistryError, fmt, io, mpsc, poll_fn,
    send_empty_response_with_headers, sleep,
};
#[cfg(any(test, feature = "test-support"))]
use super::{FirstObservation, PeerResetProof, RequestTrace};
use super::executor::{LegacyEntropy, LegacyRange, LegacyResponsePlan};
use super::session_io::{LegacyDownlinkCommand, LegacyUploadMessage, LegacyWriteFailure};

pub(super) struct LegacyRequestGuard {
    lease: Option<XhttpH2LegacySessionLease>,
    unfinished_post: Option<CancellationToken>,
}

impl LegacyRequestGuard {
    pub(super) fn new(lease: XhttpH2LegacySessionLease) -> Self {
        Self {
            lease: Some(lease),
            unfinished_post: None,
        }
    }

    /// Losing the POST owner before its response has been checked is a
    /// request failure. GET retirement has a different contract: an ended
    /// datagram request may still need its acknowledgement after GET loss.
    pub(super) fn post(lease: XhttpH2LegacySessionLease, stop: &CancellationToken) -> Self {
        Self { lease: Some(lease), unfinished_post: Some(stop.clone()) }
    }

    pub(super) fn post_sent(mut self) {
        self.unfinished_post = None;
    }

    /// A committed GET relinquishes the download only. A dropped future,
    /// peer reset or send failure still cancels the entire application.
    pub(super) fn download_sent(mut self) {
        if let Some(lease) = self.lease.take() {
            if lease.control().is_cancelled() || lease.control().error_termination() {
                lease.cancel();
            } else {
                lease.finish_download();
            }
        }
    }
}

impl Drop for LegacyRequestGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            if self.unfinished_post.as_ref().is_some_and(|stop| !stop.is_cancelled()) {
                lease.control().mark_error_termination();
            }
            lease.cancel();
        }
    }
}

pub(super) fn reject_admission(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    error: &XhttpSessionRegistryError,
) -> Result<(), XhttpH2LegacyError> {
    send_empty_response_with_headers(&mut respond, admission_status(error), true, response_headers)
        .map_err(XhttpH2LegacyError::H2)
}

pub(super) fn admission_status(error: &XhttpSessionRegistryError) -> StatusCode {
    match error {
        XhttpSessionRegistryError::InvalidSessionId => StatusCode::BAD_REQUEST,
        XhttpSessionRegistryError::ClientAuthForbidden => StatusCode::FORBIDDEN,
        XhttpSessionRegistryError::SessionCapacityExceeded
        | XhttpSessionRegistryError::PacketUp(
            crate::xhttp_packet_up_server::PacketUpServerError::Inbox(
                weneed_transport_core::PacketInboxError::PacketBudgetExceeded
                | weneed_transport_core::PacketInboxError::ByteBudgetExceeded,
            ),
        ) => StatusCode::SERVICE_UNAVAILABLE,
        XhttpSessionRegistryError::SessionNotFound
        | XhttpSessionRegistryError::ApplicationAlreadyTaken
        | XhttpSessionRegistryError::ApplicationConflict
        | XhttpSessionRegistryError::ApplicationClosed
        | XhttpSessionRegistryError::UploadSourceConflict
        | XhttpSessionRegistryError::DuplicateStreamUp => StatusCode::CONFLICT,
        XhttpSessionRegistryError::NoTokioRuntime
        | XhttpSessionRegistryError::ApplicationPolicy(_)
        | XhttpSessionRegistryError::PacketUp(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub(super) fn reject_dispatch(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    _error: XhttpH2LegacyDispatchError,
) -> Result<(), XhttpH2LegacyError> {
    send_empty_response_with_headers(
        &mut respond,
        StatusCode::SERVICE_UNAVAILABLE,
        true,
        response_headers,
    )
    .map_err(XhttpH2LegacyError::H2)
}

pub(super) fn legacy_response_headers(headers: &mut HeaderMap, include_sse_content_type: bool) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_ACCEL_BUFFERING, HeaderValue::from_static("no"));
    if include_sse_content_type {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    }
}

pub(super) fn start_legacy_response(
    mut respond: SendResponse<Bytes>,
    mut response_headers: HeaderMap,
    include_sse_content_type: bool,
) -> Result<h2::SendStream<Bytes>, XhttpH2LegacyError> {
    legacy_response_headers(&mut response_headers, include_sse_content_type);
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|error| XhttpH2LegacyError::ResponseBuild(error.to_string().into_boxed_str()))?;
    response.headers_mut().clone_from(&response_headers);
    respond
        .send_response(response, false)
        .map_err(XhttpH2LegacyError::H2)
}


pub(super) fn upload_body_failure(
    error: &h2::Error,
    #[cfg(any(test, feature = "test-support"))] stream_id: u32,
    sender: &LegacyUploadSender,
    control: &LegacySessionControl,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<&Arc<RequestTrace>>,
) -> XhttpH2LegacyError {
    #[cfg(any(test, feature = "test-support"))]
    let test_proof = test_trace.and_then(|trace| trace.recv_error(error, stream_id));
    #[cfg(any(test, feature = "test-support"))]
    if let Some(trace) = test_trace { trace.failure_source("upload", test_proof.clone()); }
    let message = error.to_string().into_boxed_str();
    control.mark_error_termination();
    let _ = sender.try_send(LegacyUploadMessage::Error {
        kind: io::ErrorKind::ConnectionReset,
        message: message.clone(),
        #[cfg(any(test, feature = "test-support"))] proof: test_proof.clone(),
    });
    #[cfg(any(test, feature = "test-support"))]
    control.test_cancel_from(test_proof);
    #[cfg(not(any(test, feature = "test-support")))]
    control.cancel();
    XhttpH2LegacyError::Upload(message)
}

pub(super) async fn finish_upload_body(
    sender: &LegacyUploadSender,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) {
    let sent = tokio::select! {
        biased;
        result = sender.send(LegacyUploadMessage::End) => result.is_ok(),
        () = control.upload_stopped() => return,
        () = wait_cancelled(
            process_cancellation.clone(),
            cancellation_poll_interval,
        ) => {
            control.cancel();
            false
        },
    };
    if !sent {
        control.cancel();
    }
}

pub(super) async fn pump_upload_body(
    mut body: h2::RecvStream,
    sender: LegacyUploadSender,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    cancellation_poll_interval: Duration,
    mut first_payload_lease: Option<XhttpH2LegacySessionLease>,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<u64, XhttpH2LegacyError> {
    let mut submitted = 0_u64;
    loop {
        let next_data = body.data();

        tokio::select! {
            biased;
            () = control.upload_stopped() => {
                #[cfg(feature = "transport-xhttp")]
                if let Err(error) = super::request_end::finish(
                    &mut body, &control, &process_cancellation, submitted,
                ).await {
                    control.cancel_with_error();
                    return Err(error);
                }
                return Ok(submitted);
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                return Ok(submitted);
            }
            data = next_data => match data {
                Some(Ok(mut bytes)) => {
                    if !bytes.is_empty()
                        && let Some(lease) = first_payload_lease.take()
                    {
                        lease.mark_stream_up_payload();
                    }
                    while bytes.has_remaining() {
                        let length = bytes.remaining().min(LEGACY_TRANSFER_CHUNK_BYTES);
                        let chunk = bytes.split_to(length);
                        let sent = tokio::select! {
                            biased;
                            () = control.upload_stopped() => false,
                            () = wait_cancelled(
                                process_cancellation.clone(),
                                cancellation_poll_interval,
                            ) => {
                                control.cancel();
                                false
                            },
                            result = sender.send(LegacyUploadMessage::Data(chunk)) => {
                                result.is_ok()
                            },
                        };
                        if !sent {
                            #[cfg(feature = "transport-xhttp")]
                            if !process_cancellation.is_cancelled() && control.upload_boundary().protocol_end().is_some() {
                                control.cancel_with_error();
                                return Err(XhttpH2LegacyError::Upload("undelivered request data after terminal".into()));
                            }
                            control.cancel();
                            return Ok(submitted);
                        }
                        submitted = submitted.saturating_add(length as u64);
                        if let Err(error) = body.flow_control().release_capacity(length) {
                            control.cancel_with_error();
                            return Err(XhttpH2LegacyError::H2(error));
                        }
                    }
                }
                Some(Err(error)) => {
                    return Err(upload_body_failure(
                        &error,
                        #[cfg(any(test, feature = "test-support"))]
                        body.stream_id().as_u32(),
                        &sender,
                        &control,
                        #[cfg(any(test, feature = "test-support"))]
                        test_trace.as_ref(),
                    ));
                }
                None => {
                    finish_upload_body(&sender, &control, &process_cancellation, cancellation_poll_interval).await;
                    return Ok(submitted);
                }
            }
        }
    }
}

pub(super) fn finish_legacy_response(
    response: &mut h2::SendStream<Bytes>,
    control: &LegacySessionControl,
) -> Result<(), XhttpH2LegacyError> {
    if control.error_termination() {
        response.send_reset(h2::Reason::CANCEL);
        return Ok(());
    }
    response.send_data(Bytes::new(), true).map_err(XhttpH2LegacyError::H2)
}

async fn finish_cancelled_downlink(
    response: &mut h2::SendStream<Bytes>,
    receiver: LegacyDownlinkReceiver,
    control: &LegacySessionControl,
    #[cfg(feature = "transport-xhttp")] stop: &CancellationToken,
) {
    #[cfg(any(test, feature = "test-support"))]
    {
        let proof = control.test_first_cancel.at_cancelled_branch();
        receiver.record_close(proof);
    }
    // Retire even commands that have not reached send_h2_bytes yet.
    drop(receiver);
    #[cfg(feature = "transport-xhttp")]
    control.upload_boundary().cancelled_download(stop.is_cancelled()).await;
    if control.error_termination() {
        response.send_reset(h2::Reason::CANCEL);
    } else {
        let _ = response.send_data(Bytes::new(), true);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn record_downlink_reset(
    value: &Result<h2::Reason, h2::Error>,
    response: &h2::SendStream<Bytes>,
    receiver: &LegacyDownlinkReceiver,
    control: &LegacySessionControl,
    test_trace: Option<&Arc<RequestTrace>>,
) {
    let proof = test_trace.and_then(|trace| {
        trace.poll_reset("downlink.poll_reset", value, response.stream_id().as_u32())
    });
    if let Some(trace) = test_trace {
        trace.failure_source("downlink", proof.clone());
    }
    receiver.record_close(proof.clone());
    control.test_cancel_from(proof);
}

pub(super) enum LegacyDownlinkTurn {
    Cancelled,
    #[cfg(any(test, feature = "test-support"))]
    Reset(Result<h2::Reason, h2::Error>),
    #[cfg(not(any(test, feature = "test-support")))]
    Reset,
    Command(Option<LegacyDownlinkCommand>),
}

pub(super) async fn pump_downlink_response(
    mut response: h2::SendStream<Bytes>,
    mut receiver: LegacyDownlinkReceiver,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    cancellation_poll_interval: Duration,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    loop {
        let turn = tokio::select! {
            biased;
            () = control.cancelled() => {
                LegacyDownlinkTurn::Cancelled
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                LegacyDownlinkTurn::Cancelled
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] { LegacyDownlinkTurn::Reset(value) }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; LegacyDownlinkTurn::Reset }
            },
            command = receiver.recv() => LegacyDownlinkTurn::Command(command),
        };
        match turn {
            LegacyDownlinkTurn::Cancelled => {
                finish_cancelled_downlink(
                    &mut response, receiver, &control,
                    #[cfg(feature = "transport-xhttp")]
                    &process_cancellation,
                ).await;
                return Ok(());
            }
            LegacyDownlinkTurn::Command(None) => {
                #[cfg(feature = "transport-xhttp")]
                control.before_download_end().await;
                #[cfg(any(test, feature = "test-support"))]
                receiver.record_close(None);
                let end = finish_legacy_response(&mut response, &control);
                if end.is_err() {
                    control.cancel();
                }
                return end;
            }
            #[cfg(any(test, feature = "test-support"))]
            LegacyDownlinkTurn::Reset(value) => {
                record_downlink_reset(&value, &response, &receiver, &control, test_trace.as_ref());
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            #[cfg(not(any(test, feature = "test-support")))]
            LegacyDownlinkTurn::Reset => {
                control.cancel();
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            LegacyDownlinkTurn::Command(Some(command)) => {
                let result = send_h2_bytes(
                    &mut response,
                    command.bytes,
                    &control,
                    &process_cancellation,
                    cancellation_poll_interval,
                )
                .await;
                let completion = match &result {
                    Ok(()) => Ok(()),
                    Err(XhttpH2LegacyError::DownlinkReset) => Err(LegacyWriteFailure::Reset),
                    Err(XhttpH2LegacyError::Cancelled) => Err(LegacyWriteFailure::Cancelled),
                    Err(_) => Err(LegacyWriteFailure::H2),
                };
                let _ = command.completed.send(completion);
                if let Err(error) = result {
                    control.cancel();
                    if matches!(error, XhttpH2LegacyError::Cancelled) {
                        finish_cancelled_downlink(
                            &mut response, receiver, &control,
                            #[cfg(feature = "transport-xhttp")]
                            &process_cancellation,
                        ).await;
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
    }
}

pub(super) async fn hold_stream_up_without_padding(
    response: &mut h2::SendStream<Bytes>,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<&Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    tokio::select! {
        biased;
        () = control.cancelled() => Ok(()),
        () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
            control.cancel();
            Ok(())
        }
        value = poll_fn(|context| response.poll_reset(context)) => {
            control.mark_error_termination();
            #[cfg(any(test, feature = "test-support"))] {
                let proof = test_trace.and_then(|trace| trace.poll_reset("post_hold_no_padding.poll_reset", &value, response.stream_id().as_u32()));
                if let Some(trace) = test_trace { trace.failure_source("post_hold", proof.clone()); }
            control.test_cancel_from(proof);
            }
            #[cfg(not(any(test, feature = "test-support")))] { let _ = value; control.cancel(); }
            Err(XhttpH2LegacyError::DownlinkReset)
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn record_post_hold_reset(
    value: &Result<h2::Reason, h2::Error>,
    response: &h2::SendStream<Bytes>,
    control: &LegacySessionControl,
    test_trace: Option<&Arc<RequestTrace>>,
) {
    let proof = test_trace.and_then(|trace| {
        trace.poll_reset(
            "post_hold.poll_reset",
            value,
            response.stream_id().as_u32(),
        )
    });
    if let Some(trace) = test_trace {
        trace.failure_source("post_hold", proof.clone());
    }
    control.test_cancel_from(proof);
}

pub(super) enum StreamUpHoldTurn {
    Cancelled,
    #[cfg(any(test, feature = "test-support"))]
    Reset(Result<h2::Reason, h2::Error>),
    #[cfg(not(any(test, feature = "test-support")))]
    Reset,
    NextPadding,
}


pub(super) async fn hold_stream_up_response(
    response: &mut h2::SendStream<Bytes>,
    settings: (bool, LegacyResponsePlan, Duration),
    entropy: Arc<dyn LegacyEntropy>,
    control: LegacySessionControl,
    process_cancellation: CancellationToken,
    #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
) -> Result<(), XhttpH2LegacyError> {
    let (padding_eligible, plan, cancellation_poll_interval) = settings;
    let padding_enabled = padding_eligible && plan.stream_up_server_secs.to > 0;
    if !padding_enabled {
        return hold_stream_up_without_padding(
            response, &control, &process_cancellation, cancellation_poll_interval,
            #[cfg(any(test, feature = "test-support"))]
            test_trace.as_ref(),
        ).await;
    }
    loop {
        let length = usize::try_from(sample_range(plan.padding_bytes, entropy.as_ref())?)
            .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange)?;
        match send_h2_padding(
            response,
            length,
            &control,
            &process_cancellation,
            cancellation_poll_interval,
        )
        .await
        {
            Ok(()) => {}
            Err(XhttpH2LegacyError::Cancelled) => {
                control.cancel();
                return Ok(());
            }
            Err(error) => return Err(error),
        }

        let delay = sample_duration(plan.stream_up_server_secs, entropy.as_ref())?;
        let turn = tokio::select! {
            biased;
            () = control.cancelled() => {
                StreamUpHoldTurn::Cancelled
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                control.cancel();
                StreamUpHoldTurn::Cancelled
            }
            value = poll_fn(|context| response.poll_reset(context)) => {
                #[cfg(any(test, feature = "test-support"))] { StreamUpHoldTurn::Reset(value) }
                #[cfg(not(any(test, feature = "test-support")))] { let _ = value; StreamUpHoldTurn::Reset }
            },
            () = sleep(delay) => StreamUpHoldTurn::NextPadding,
        };
        match turn {
            StreamUpHoldTurn::Cancelled => {
                return Ok(());
            }
            #[cfg(any(test, feature = "test-support"))]
            StreamUpHoldTurn::Reset(value) => {
                control.mark_error_termination();
                record_post_hold_reset(&value, response, &control, test_trace.as_ref());
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            #[cfg(not(any(test, feature = "test-support")))]
            StreamUpHoldTurn::Reset => {
                control.cancel_with_error();
                return Err(XhttpH2LegacyError::DownlinkReset);
            }
            StreamUpHoldTurn::NextPadding => {}
        }
    }
}

pub(super) async fn send_h2_padding(
    stream: &mut h2::SendStream<Bytes>,
    mut remaining: usize,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) -> Result<(), XhttpH2LegacyError> {
    while remaining > 0 {
        let length = remaining.min(LEGACY_TRANSFER_CHUNK_BYTES);
        let chunk = Bytes::from_static(&LEGACY_PADDING_CHUNK).slice(..length);
        send_h2_bytes(
            stream,
            chunk,
            control,
            process_cancellation,
            cancellation_poll_interval,
        )
        .await?;
        remaining -= length;
    }
    Ok(())
}

pub(super) async fn send_h2_bytes(
    stream: &mut h2::SendStream<Bytes>,
    mut bytes: Bytes,
    control: &LegacySessionControl,
    process_cancellation: &CancellationToken,
    cancellation_poll_interval: Duration,
) -> Result<(), XhttpH2LegacyError> {
    while bytes.has_remaining() {
        stream.reserve_capacity(bytes.remaining());
        let capacity = tokio::select! {
            biased;
            () = control.cancelled() => {
                return Err(XhttpH2LegacyError::Cancelled);
            }
            () = wait_cancelled(process_cancellation.clone(), cancellation_poll_interval) => {
                return Err(XhttpH2LegacyError::Cancelled);
            }
            capacity = poll_fn(|context| stream.poll_capacity(context)) => capacity,
        };
        let capacity = capacity
            .ok_or(XhttpH2LegacyError::DownlinkReset)?
            .map_err(XhttpH2LegacyError::H2)?;
        if capacity == 0 {
            return Err(XhttpH2LegacyError::DownlinkReset);
        }
        let chunk = bytes.split_to(capacity.min(bytes.remaining()));
        stream
            .send_data(chunk, false)
            .map_err(XhttpH2LegacyError::H2)?;
    }
    Ok(())
}

pub(super) async fn wait_cancelled(cancellation: CancellationToken, poll_interval: Duration) {
    while !cancellation.is_cancelled() {
        sleep(poll_interval).await;
    }
}

pub(super) fn sample_duration(
    range: LegacyRange,
    entropy: &dyn LegacyEntropy,
) -> Result<Duration, XhttpH2LegacyError> {
    let seconds = sample_range(range, entropy)?.max(0);
    Ok(Duration::from_secs(
        u64::try_from(seconds).unwrap_or_default(),
    ))
}

pub(super) fn sample_range(
    range: LegacyRange,
    entropy: &dyn LegacyEntropy,
) -> Result<i32, XhttpH2LegacyError> {
    if range.from == range.to {
        return Ok(range.from);
    }
    let width = u32::try_from(i64::from(range.to) - i64::from(range.from))
        .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange)?;
    let threshold = width.wrapping_neg() % width;
    loop {
        let mut bytes = [0_u8; 4];
        entropy.fill(&mut bytes)?;
        let sample = u32::from_ne_bytes(bytes);
        if sample >= threshold {
            let offset = sample % width;
            return i32::try_from(i64::from(range.from) + i64::from(offset))
                .map_err(|_| XhttpH2LegacyError::InvalidPaddingRange);
        }
    }
}

#[derive(Debug)]
pub enum XhttpH2LegacyError {
    ResponseBuild(Box<str>),
    H2(h2::Error),
    Upload(Box<str>),
    DownlinkReset,
    Cancelled,
    EntropyUnavailable,
    InvalidPaddingRange,
}

impl fmt::Display for XhttpH2LegacyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResponseBuild(error) => {
                write!(formatter, "building Legacy XHTTP response: {error}")
            }
            Self::H2(error) => write!(formatter, "Legacy XHTTP H2 failure: {error}"),
            Self::Upload(error) => write!(formatter, "Legacy XHTTP upload failed: {error}"),
            Self::DownlinkReset => formatter.write_str("Legacy XHTTP downlink was reset"),
            Self::Cancelled => formatter.write_str("Legacy XHTTP request was cancelled"),
            Self::EntropyUnavailable => {
                formatter.write_str("Legacy XHTTP padding entropy is unavailable")
            }
            Self::InvalidPaddingRange => {
                formatter.write_str("Legacy XHTTP padding range is invalid")
            }
        }
    }
}

impl Error for XhttpH2LegacyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::H2(error) => Some(error),
            Self::ResponseBuild(_)
            | Self::Upload(_)
            | Self::DownlinkReset
            | Self::Cancelled
            | Self::EntropyUnavailable
            | Self::InvalidPaddingRange => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub(super) struct TestChannelClose {
    // Observed includes an unknown source; later facts cannot rewrite it.
    pub(super) proof: std::sync::Mutex<FirstObservation<crate::h2_legacy_reset_test_proof::CancellationSource>>,
}
#[cfg(any(test, feature = "test-support"))]
impl TestChannelClose {
    pub(super) fn record(&self, proof: Option<PeerResetProof>) {
        self.record_source(proof.map(crate::h2_legacy_reset_test_proof::CancellationSource::Peer));
    }
    pub(super) fn record_source(&self, proof: Option<crate::h2_legacy_reset_test_proof::CancellationSource>) {
        let mut state = self.proof.lock().unwrap();
        if state.is_unobserved() {
            *state = FirstObservation::Observed(proof);
        }
    }
    pub(super) fn captured(&self) -> Option<PeerResetProof> {
        match self.proof.lock().unwrap().value().cloned() {
            Some(crate::h2_legacy_reset_test_proof::CancellationSource::Peer(proof)) => Some(proof),
            _ => None,
        }
    }
}
#[cfg(not(any(test, feature = "test-support")))]
pub(super) type LegacyDownlinkSender = mpsc::Sender<LegacyDownlinkCommand>;
#[cfg(not(any(test, feature = "test-support")))]
pub(super) type LegacyDownlinkReceiver = mpsc::Receiver<LegacyDownlinkCommand>;
#[cfg(any(test, feature = "test-support"))]
pub(super) struct LegacyDownlinkSender {
    pub(super) sender: mpsc::Sender<LegacyDownlinkCommand>,
    pub(super) close: Arc<TestChannelClose>,
}
#[cfg(any(test, feature = "test-support"))]
pub(super) struct LegacyDownlinkReceiver {
    pub(super) receiver: mpsc::Receiver<LegacyDownlinkCommand>,
    pub(super) close: Arc<TestChannelClose>,
}
#[cfg(any(test, feature = "test-support"))]
impl LegacyDownlinkSender {
    pub(super) fn blocking_send(
        &self,
        command: LegacyDownlinkCommand,
    ) -> Result<(), mpsc::error::SendError<LegacyDownlinkCommand>> {
        self.sender.blocking_send(command)
    }
    pub(super) fn captured_close(&self) -> Option<PeerResetProof> {
        self.close.captured()
    }
}
#[cfg(any(test, feature = "test-support"))]
impl LegacyDownlinkReceiver {
    pub(super) async fn recv(&mut self) -> Option<LegacyDownlinkCommand> {
        self.receiver.recv().await
    }
    pub(super) fn record_close(&self, proof: Option<PeerResetProof>) {
        self.close.record(proof);
    }
}

pub(super) type LegacyUploadSender = mpsc::Sender<LegacyUploadMessage>;
