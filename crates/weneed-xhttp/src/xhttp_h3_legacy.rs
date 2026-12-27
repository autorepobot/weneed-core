// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary XHTTP request bodies on HTTP/3, using the same logical sessions
//! and bounded application channels as the H2 executor.

use weneed_h3_transport::{
    error::H3Error,
    server::{H3Request, H3RequestBody, H3ResponseWriter},
};

use super::session_io::{
    LegacyStreamOneGuard, LegacyUploadMessage, LegacyWriteFailure, legacy_downlink_channel,
    legacy_upload_channel,
};
use super::wire_and_close::{
    LegacyDownlinkReceiver, LegacyRequestGuard, LegacyUploadSender, admission_status,
    legacy_response_headers, sample_duration, sample_range,
};
use super::{
    LEGACY_PADDING_CHUNK, LEGACY_TRANSFER_CHUNK_BYTES, LegacySessionControl,
    XhttpH2LegacyApplication, XhttpH2LegacyExecutor, XhttpH2LegacyKind,
};
use crate::xhttp_h3_server::{
    H3RequestOperation, RequestOperationError, XhttpH3PacketEndpointObserver,
    is_request_local_transport_end, request_operation_error, write_finite_response,
};
use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode};
use tokio::time::sleep;

pub struct H3LegacyRequestContext {
    pub kind: XhttpH2LegacyKind,
    pub headers: HeaderMap,
    pub padding_eligible: bool,
    pub resolved_peer: Option<std::net::SocketAddr>,
}

enum PostEnd {
    Ready,
    PeerStopped,
}

impl XhttpH2LegacyExecutor {
    /// # Errors
    ///
    /// Returns `RequestOperationError` if validation, state transition, or transport execution fails.
    pub async fn handle_h3(
        &self,
        request: &mut H3Request,
        context: H3LegacyRequestContext,
        observer: &XhttpH3PacketEndpointObserver,
        admitted: impl FnOnce(),
    ) -> Result<(), RequestOperationError> {
        let run = self.handle_h3_request(request, context, observer, admitted);
        tokio::select! {
            biased;
            () = self.process_cancellation.cancelled() => Ok(()),
            result = run => match result {
                Err(error) if is_request_local_transport_end(&error.error) => Ok(()),
                result => result,
            },
        }
    }

    async fn handle_h3_request(
        &self,
        request: &mut H3Request,
        context: H3LegacyRequestContext,
        observer: &XhttpH3PacketEndpointObserver,
        admitted: impl FnOnce(),
    ) -> Result<(), RequestOperationError> {
        let H3LegacyRequestContext {
            kind,
            headers,
            padding_eligible,
            resolved_peer,
        } = context;
        let capacity = self.policy.channel_capacity;
        match kind {
            XhttpH2LegacyKind::StreamDown { session_id } => {
                let binding = match self.registry.claim_legacy_application(&session_id) {
                    Ok(binding) => binding,
                    Err(error) => {
                        return reject(request, headers, admission_status(&error), observer).await;
                    }
                };
                let control = binding.control;
                let download = LegacyRequestGuard::new(binding.lease);
                let (writer, receiver) = legacy_downlink_channel(capacity, &control);
                let application =
                    XhttpH2LegacyApplication::new_unified(binding.upload, writer, control.clone());
                if self.applications.try_dispatch(application).is_err() {
                    control.cancel_with_error();
                    return reject(request, headers, StatusCode::SERVICE_UNAVAILABLE, observer)
                        .await;
                }
                let (_, response) = request.split_io();
                start_response(response, headers, self.response.include_sse_content_type).await?;
                admitted();
                pump_downlink(response, receiver, &control).await?;
                download.download_sent();
                Ok(())
            }
            XhttpH2LegacyKind::StreamOne => {
                let control = LegacySessionControl::new();
                let _guard = LegacyStreamOneGuard::new(control.clone());
                let (sender, mut upload) = legacy_upload_channel(capacity, &control);
                upload.peer = resolved_peer;
                let (writer, receiver) = legacy_downlink_channel(capacity, &control);
                let application = XhttpH2LegacyApplication::new(upload, writer, control.clone());
                if self.applications.try_dispatch(application).is_err() {
                    return reject(request, headers, StatusCode::SERVICE_UNAVAILABLE, observer)
                        .await;
                }
                let (upload, response) = request.split_io();
                start_response(response, headers, self.response.include_sse_content_type).await?;
                admitted();
                let boundary = control.upload_boundary();
                let (submitted, ()) = tokio::try_join!(
                    boundary.duplex_request(pump_upload(upload, sender, &control, None)),
                    pump_downlink(response, receiver, &control),
                )?;
                check_consumption(&control, submitted)
            }
            XhttpH2LegacyKind::StreamUp { session_id } => {
                let (sender, mut upload) =
                    legacy_upload_channel(capacity, &LegacySessionControl::new());
                upload.peer = resolved_peer;
                let lease = match self.registry.register_stream_up(&session_id, upload) {
                    Ok(lease) => lease,
                    Err(error) => {
                        return reject(request, headers, admission_status(&error), observer).await;
                    }
                };
                let guard = LegacyRequestGuard::post(lease.clone(), &self.process_cancellation);
                let (upload, response) = request.split_io();
                start_response(response, headers, false).await?;
                admitted();
                let (submitted, end) = tokio::try_join!(
                    pump_upload(upload, sender, lease.control(), Some(&lease)),
                    self.hold_upload_response(response, lease.control(), padding_eligible),
                )?;
                // Finishing this POST acknowledges the request. Only the
                // download on the independent GET may finish earlier.
                check_consumption(lease.control(), submitted)?;
                if matches!(end, PostEnd::Ready)
                    && !lease.control().upload_boundary().confirm_post(submitted, &self.process_cancellation).await
                    // A recorded application error already resets the writer.
                    // Do not invent a second request framing error for it.
                    && !lease.control().error_termination()
                {
                    lease.control().cancel_with_error();
                    return Err(request_operation_error(
                        H3RequestOperation::RequestBody,
                        H3Error::Protocol("unconfirmed POST".into()),
                    ));
                }
                match end {
                    PostEnd::Ready => {
                        finish_response(response, lease.control()).await?;
                        guard.post_sent();
                        Ok(())
                    }
                    PostEnd::PeerStopped => Ok(()),
                }
            }
        }
    }

    async fn hold_upload_response(
        &self,
        response: &mut H3ResponseWriter,
        control: &LegacySessionControl,
        padding_eligible: bool,
    ) -> Result<PostEnd, RequestOperationError> {
        let mut stopped = response.stopped();
        let padding = async {
            if !padding_eligible || self.response.stream_up_server_secs.to <= 0 {
                return std::future::pending().await;
            }
            let error = |source: super::XhttpH2LegacyError| {
                request_operation_error(
                    H3RequestOperation::ResponseData,
                    H3Error::Io(std::io::Error::other(source)),
                )
            };
            loop {
                let mut remaining = usize::try_from(
                    sample_range(self.response.padding_bytes, self.entropy.as_ref())
                        .map_err(error)?,
                )
                .map_err(|_| error(super::XhttpH2LegacyError::InvalidPaddingRange))?;
                while remaining > 0 {
                    let length = remaining.min(LEGACY_TRANSFER_CHUNK_BYTES);
                    let chunk = LEGACY_PADDING_CHUNK
                        .get(..length)
                        .unwrap_or(&LEGACY_PADDING_CHUNK);
                    send_data(response, Bytes::from_static(chunk)).await?;
                    remaining -= length;
                }
                sleep(
                    sample_duration(self.response.stream_up_server_secs, self.entropy.as_ref())
                        .map_err(error)?,
                )
                .await;
            }
        };
        tokio::select! {
            biased;
            () = control.cancelled() => {},
            result = &mut stopped => {
                control.cancel_with_error();
                stopped_response(result)?;
                return Ok(PostEnd::PeerStopped);
            }
            result = padding => return result,
        }
        Ok(PostEnd::Ready)
    }
}

async fn reject(
    request: &mut H3Request,
    headers: HeaderMap,
    status: StatusCode,
    observer: &XhttpH3PacketEndpointObserver,
) -> Result<(), RequestOperationError> {
    write_finite_response(request, head(status, headers), observer).await
}

fn head(status: StatusCode, headers: HeaderMap) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

async fn start_response(
    response: &mut H3ResponseWriter,
    mut headers: HeaderMap,
    include_sse_content_type: bool,
) -> Result<(), RequestOperationError> {
    legacy_response_headers(&mut headers, include_sse_content_type);
    response
        .send_response_head(head(StatusCode::OK, headers))
        .await
        .map_err(|error| request_operation_error(H3RequestOperation::ResponseHeaders, error))
}

fn check_consumption(
    control: &LegacySessionControl,
    submitted: u64,
) -> Result<(), RequestOperationError> {
    if control.surplus_after_terminal(submitted) {
        control.cancel_with_error();
        return Err(request_operation_error(
            H3RequestOperation::RequestBody,
            H3Error::Protocol("payload beyond request terminal".into()),
        ));
    }
    Ok(())
}

// One task alternates QUIC reads and application sends. Keep the same
// subscription across receives and sends, including when backpressure
// cancels just one turn of a select. Never poll a completed future again.
struct RequestStop<'a, F>(Option<std::pin::Pin<&'a mut F>>);

impl<F: Future<Output = ()>> RequestStop<'_, F> {
    async fn wait(&mut self) {
        if let Some(wait) = &mut self.0 {
            wait.as_mut().await;
            self.0 = None;
        }
    }
}

// Keep the current QUIC receive future pinned when a protocol terminal
// arrives. The deadline is attached to that terminal, not to each empty
// DATA frame. A generic cancellation has no HTTP suffix to await.
async fn receive_step<T>(
    control: &LegacySessionControl,
    stop: &mut RequestStop<'_, impl Future<Output = ()>>,
    submitted: u64,
    receive: impl Future<Output = Result<T, H3Error>>,
) -> Result<Option<T>, H3Error> {
    tokio::pin!(receive);
    tokio::select! {
        biased;
        () = stop.wait() => {}
        result = &mut receive => return result.map(Some),
    }
    let Some(at) = control.upload_boundary().protocol_end() else {
        return Ok(None);
    };
    if control.error_termination() {
        return Ok(None);
    }
    if control.surplus_after_terminal(submitted) {
        return Err(surplus());
    }
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(at + std::time::Duration::from_secs(1)) => {
            Err(H3Error::Protocol("missing request FIN after terminal".into()))
        }
        result = &mut receive => result.map(Some),
    }
}

fn surplus() -> H3Error {
    H3Error::Protocol("unexpected request data after terminal".into())
}

async fn pump_upload(
    upload: &mut H3RequestBody,
    sender: LegacyUploadSender,
    control: &LegacySessionControl,
    mut first_payload_lease: Option<&crate::xhttp_h2_legacy::XhttpH2LegacySessionLease>,
) -> Result<u64, RequestOperationError> {
    let mut submitted = 0_u64;
    let stopped = control.upload_stopped();
    tokio::pin!(stopped);
    let mut stop = RequestStop(Some(stopped));
    let result = async {
        loop {
            let Some(next) = receive_step(control, &mut stop, submitted, upload.recv_chunk()).await? else {
                upload.stop();
                return Ok(());
            };
            let Some(chunk) = next else { break };
            tokio::task::consume_budget().await;
            if chunk.is_empty() {
                continue;
            }
            if let Some(lease) = first_payload_lease.take() {
                lease.mark_stream_up_payload();
            }
            let size = chunk.len() as u64;
            let sent = tokio::select! {
                biased;
                () = stop.wait() => false,
                result = sender.send(LegacyUploadMessage::Data(chunk)) => result.is_ok(),
            };
            if !sent {
                if !control.error_termination() && control.upload_boundary().protocol_end().is_some() {
                    return Err(surplus());
                }
                control.cancel();
                upload.stop();
                return Ok(());
            }
            submitted = submitted.saturating_add(size);
        }
        if receive_step(control, &mut stop, submitted, upload.end()).await?.is_none() {
            upload.stop();
            return Ok(());
        }
        control.upload_boundary().record_request_end(submitted);
        if control.surplus_after_terminal(submitted) {
            return Err(surplus());
        }
        tokio::select! {
            biased;
            () = stop.wait() => {}
            end = sender.send(LegacyUploadMessage::End) => {
                if end.is_err() {
                    control.cancel();
                }
            }
        }
        Ok(())
    }.await;
    result.map(|()| submitted).map_err(|error| {
        control.cancel_with_error();
        request_operation_error(H3RequestOperation::RequestBody, error)
    })
}

async fn pump_downlink(
    response: &mut H3ResponseWriter,
    mut receiver: LegacyDownlinkReceiver,
    control: &LegacySessionControl,
) -> Result<(), RequestOperationError> {
    let mut stopped = response.stopped();
    let cancelled = loop {
        let command = tokio::select! {
            biased;
            () = control.cancelled() => break true,
            result = &mut stopped => {
                control.download_lost();
                control.cancel();
                return stopped_response(result);
            }
            command = receiver.recv() => command,
        };
        let Some(command) = command else { break false };
        let result = tokio::select! {
            biased;
            () = control.cancelled() => {
                let _ = command.completed.send(Err(LegacyWriteFailure::Cancelled));
                break true;
            }
            result = send_data(response, command.bytes) => result,
        };
        let _ = command.completed.send(if result.is_ok() {
            Ok(())
        } else {
            Err(LegacyWriteFailure::Reset)
        });
        result?;
    };
    drop(receiver);
    if cancelled {
        control.upload_boundary().cancelled_download(false).await;
    } else {
        control.before_download_end().await;
    }
    finish_response(response, control).await
}

async fn send_data(
    response: &mut H3ResponseWriter,
    bytes: Bytes,
) -> Result<(), RequestOperationError> {
    response
        .send_data(bytes)
        .await
        .map_err(|error| request_operation_error(H3RequestOperation::ResponseData, error))
}

async fn finish_response(
    response: &mut H3ResponseWriter,
    control: &LegacySessionControl,
) -> Result<(), RequestOperationError> {
    if control.error_termination() {
        // The response writer's owner resets the unfinished send half.
        return Ok(());
    }
    response
        .finish()
        .await
        .map_err(|error| request_operation_error(H3RequestOperation::ResponseFinish, error))
}

fn stopped_response(
    result: Result<Option<u64>, weneed_h3_transport::h3::quic::StreamErrorIncoming>,
) -> Result<(), RequestOperationError> {
    result.map(|_| ()).map_err(|error| {
        request_operation_error(
            H3RequestOperation::ResponseStop,
            H3Error::H3SendCompletion(error),
        )
    })
}

#[cfg(test)]
mod upload_stop_tests {
    use super::{LegacySessionControl, RequestStop, receive_step};
    use std::future::{poll_fn, ready};
    use std::task::Poll;

    #[tokio::test]
    async fn ready_data_and_a_cancelled_send_share_the_same_terminal_wait() {
        let control = LegacySessionControl::new();
        let (end, done) = tokio::sync::oneshot::channel();
        let once = async { done.await.expect("signal"); };
        tokio::pin!(once);
        let mut marker = RequestStop(Some(once));
        for i in 0..16 {
            assert_eq!(
                receive_step(&control, &mut marker, i, ready(Ok(i))).await.expect("data"),
                Some(i)
            );
        }
        {
            let wait = marker.wait();
            tokio::pin!(wait);
            poll_fn(|cx| {
                assert!(wait.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
        }
        end.send(()).expect("still subscribed");
        for _ in 0..3 {
            assert_eq!(
                receive_step(&control, &mut marker, 16, ready(Ok(17))).await.expect("cancel"),
                None
            );
            marker.wait().await;
        }
    }

    #[tokio::test]
    async fn a_completed_signal_still_checks_the_original_byte_count() {
        let control = LegacySessionControl::new();
        let boundary = control.upload_boundary();
        boundary.consumed(7);
        boundary.protocol_finished();
        let once = control.upload_stopped();
        tokio::pin!(once);
        let mut stop = RequestStop(Some(once));
        for _ in 0..3 {
            let result = receive_step(&control, &mut stop, 8, ready(Ok(()))).await;
            assert!(matches!(
                result,
                Err(super::H3Error::Protocol(reason)) if reason.contains("unexpected request data")
            ));
        }
    }
}
