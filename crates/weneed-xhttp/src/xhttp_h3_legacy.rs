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
                let _lease = LegacyRequestGuard::new(binding.lease);
                let (writer, receiver) = legacy_downlink_channel(capacity, &control);
                let application =
                    XhttpH2LegacyApplication::new_unified(binding.upload, writer, control.clone());
                if self.applications.try_dispatch(application).is_err() {
                    return reject(request, headers, StatusCode::SERVICE_UNAVAILABLE, observer)
                        .await;
                }
                let (_, response) = request.split_io();
                start_response(response, headers, self.response.include_sse_content_type).await?;
                admitted();
                pump_downlink(response, receiver, &control).await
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
                tokio::try_join!(
                    pump_upload(upload, sender, &control, None),
                    pump_downlink(response, receiver, &control),
                )?;
                Ok(())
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
                let _guard = LegacyRequestGuard::new(lease.clone());
                let (upload, response) = request.split_io();
                start_response(response, headers, false).await?;
                admitted();
                tokio::try_join!(
                    pump_upload(upload, sender, lease.control(), Some(&lease)),
                    self.hold_upload_response(response, lease.control(), padding_eligible),
                )?;
                Ok(())
            }
        }
    }

    async fn hold_upload_response(
        &self,
        response: &mut H3ResponseWriter,
        control: &LegacySessionControl,
        padding_eligible: bool,
    ) -> Result<(), RequestOperationError> {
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
                control.cancel();
                return stopped_response(result);
            }
            result = padding => return result,
        }
        finish_response(response, control).await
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

async fn pump_upload(
    upload: &mut H3RequestBody,
    sender: LegacyUploadSender,
    control: &LegacySessionControl,
    mut first_payload_lease: Option<&crate::xhttp_h2_legacy::XhttpH2LegacySessionLease>,
) -> Result<(), RequestOperationError> {
    let pump = async {
        while let Some(chunk) = upload.recv_chunk().await? {
            if !chunk.is_empty() {
                if let Some(lease) = first_payload_lease.take() {
                    lease.mark_stream_up_payload();
                }
                if sender.send(LegacyUploadMessage::Data(chunk)).await.is_err() {
                    return Ok(());
                }
            }
        }
        upload.end().await?;
        let _ = sender.send(LegacyUploadMessage::End).await;
        Ok(())
    };
    tokio::select! {
        biased;
        () = control.cancelled() => {
            upload.stop();
            Ok(())
        }
        result = pump => {
            result.map_err(|error| {
                control.cancel_with_error();
                request_operation_error(H3RequestOperation::RequestBody, error)
            })
        }
    }
}

async fn pump_downlink(
    response: &mut H3ResponseWriter,
    mut receiver: LegacyDownlinkReceiver,
    control: &LegacySessionControl,
) -> Result<(), RequestOperationError> {
    let mut stopped = response.stopped();
    loop {
        let command = tokio::select! {
            biased;
            () = control.cancelled() => break,
            result = &mut stopped => {
                control.cancel();
                return stopped_response(result);
            }
            command = receiver.recv() => command,
        };
        let Some(command) = command else { break };
        let result = tokio::select! {
            biased;
            () = control.cancelled() => {
                let _ = command.completed.send(Err(LegacyWriteFailure::Cancelled));
                break;
            }
            result = send_data(response, command.bytes) => result,
        };
        let _ = command.completed.send(if result.is_ok() {
            Ok(())
        } else {
            Err(LegacyWriteFailure::Reset)
        });
        result?;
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
