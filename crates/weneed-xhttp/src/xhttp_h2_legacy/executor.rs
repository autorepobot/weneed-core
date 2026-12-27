// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Bytes, CancellationToken, DEFAULT_CHANNEL_CAPACITY, DEFAULT_PADDING_FROM,
    DEFAULT_PADDING_TO, DEFAULT_STREAM_UP_SERVER_SECS_FROM, DEFAULT_STREAM_UP_SERVER_SECS_TO,
    Duration, HeaderMap, LegacySessionControl, SecureRandom, SendResponse, SystemRandom,
    XhttpH2LegacyApplication, XhttpH2LegacyError, XhttpH2LegacyKind, XhttpH2LegacyRequest,
    XhttpPlan, XhttpRequestPeer, XhttpSessionRegistry, fmt,
};
#[cfg(any(test, feature = "test-support"))]
use super::RequestTrace;
#[cfg(feature = "transport-xhttp")]
use super::{
    AtomicBool, H1UploadOwner, LEGACY_PADDING_CHUNK, LegacyUploadReader, SocketAddr,
    XhttpSessionRegistryError, io, sleep,
};
use super::session_io::{
    LegacyStreamOneGuard, legacy_downlink_channel, legacy_upload_channel,
};
#[cfg(feature = "transport-xhttp")]
use super::session_io::LegacyUploadSource;
use super::wire_and_close::{
    LegacyRequestGuard, finish_legacy_response, hold_stream_up_response, pump_downlink_response, pump_upload_body,
    reject_admission, reject_dispatch, start_legacy_response,
};
#[cfg(feature = "transport-xhttp")]
use super::wire_and_close::{sample_duration, sample_range};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2LegacyDispatchError {
    Full,
    Closed,
}

#[derive(Clone)]
pub struct XhttpH2LegacyApplicationDispatcher {
    pub(super) dispatch: Arc<
        dyn Fn(XhttpH2LegacyApplication) -> Result<(), XhttpH2LegacyDispatchError> + Send + Sync,
    >,
}

impl XhttpH2LegacyApplicationDispatcher {
    pub fn new<D>(dispatch: D) -> Self
    where
        D: Fn(XhttpH2LegacyApplication) -> Result<(), XhttpH2LegacyDispatchError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            dispatch: Arc::new(dispatch),
        }
    }

    /// # Errors
    ///
    /// Returns `XhttpH2LegacyDispatchError` if validation, state transition, or transport execution fails.
    pub fn try_dispatch(
        &self,
        application: XhttpH2LegacyApplication,
    ) -> Result<(), XhttpH2LegacyDispatchError> {
        (self.dispatch)(application)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct XhttpH2LegacyPolicy {
    pub(super) channel_capacity: usize,
    pub(super) cancellation_poll_interval: Duration,
}

impl XhttpH2LegacyPolicy {
    pub(super) fn new(cancellation_poll_interval: Duration) -> Self {
        Self {
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            cancellation_poll_interval,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LegacyResponsePlan {
    pub(super) include_sse_content_type: bool,
    pub(super) padding_bytes: LegacyRange,
    pub(super) stream_up_server_secs: LegacyRange,
}

impl LegacyResponsePlan {
    pub(super) fn from_xhttp(plan: &XhttpPlan) -> Self {
        let configured_padding = plan.padding().bytes();
        let padding_bytes = if configured_padding.from() == 0 && configured_padding.to() == 0 {
            LegacyRange::new(DEFAULT_PADDING_FROM, DEFAULT_PADDING_TO)
        } else {
            LegacyRange::new(configured_padding.from(), configured_padding.to())
        };
        let stream_up_server_secs = if let Some(ka) = plan.native_stream_up_keep_alive() {
            let (from, to) = ka.bounds();
            LegacyRange::new(
                i32::try_from(from).unwrap_or(i32::MAX),
                i32::try_from(to).unwrap_or(i32::MAX),
            )
        } else {
            let configured_server_secs = plan.stream_up().server_secs();
            if configured_server_secs.to() == 0 {
                LegacyRange::new(
                    DEFAULT_STREAM_UP_SERVER_SECS_FROM,
                    DEFAULT_STREAM_UP_SERVER_SECS_TO,
                )
            } else {
                LegacyRange::new(configured_server_secs.from(), configured_server_secs.to())
            }
        };
        Self {
            include_sse_content_type: !plan.no_sse_header(),
            padding_bytes,
            stream_up_server_secs,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LegacyRange {
    pub(super) from: i32,
    pub(super) to: i32,
}

impl LegacyRange {
    pub(super) const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }
}

pub(super) trait LegacyEntropy: Send + Sync + 'static {
    fn fill(&self, destination: &mut [u8]) -> Result<(), XhttpH2LegacyError>;
}

#[derive(Clone, Debug)]
pub(super) struct SystemLegacyEntropy(pub(super) SystemRandom);

impl SystemLegacyEntropy {
    pub(super) fn new() -> Self {
        Self(SystemRandom::new())
    }
}

impl LegacyEntropy for SystemLegacyEntropy {
    fn fill(&self, destination: &mut [u8]) -> Result<(), XhttpH2LegacyError> {
        self.0
            .fill(destination)
            .map_err(|_| XhttpH2LegacyError::EntropyUnavailable)
    }
}

/// Endpoint-owned executor for official H2 stream-one/stream-up/stream-down.
#[derive(Clone)]
pub struct XhttpH2LegacyExecutor {
    pub(super) registry: XhttpSessionRegistry,
    pub(super) applications: XhttpH2LegacyApplicationDispatcher,
    pub(super) process_cancellation: CancellationToken,
    pub(super) policy: XhttpH2LegacyPolicy,
    pub(super) response: LegacyResponsePlan,
    pub(super) entropy: Arc<dyn LegacyEntropy>,
}

impl XhttpH2LegacyExecutor {
    #[must_use]
    pub fn spawn(
        plan: &XhttpPlan,
        registry: XhttpSessionRegistry,
        applications: XhttpH2LegacyApplicationDispatcher,
        process_cancellation: CancellationToken,
        cancellation_poll_interval: Duration,
    ) -> Self {
        let policy = XhttpH2LegacyPolicy::new(cancellation_poll_interval);
        Self::spawn_inner(
            plan,
            registry,
            applications,
            process_cancellation,
            policy,
            Arc::new(SystemLegacyEntropy::new()),
        )
    }

    pub(super) fn spawn_inner(
        plan: &XhttpPlan,
        registry: XhttpSessionRegistry,
        applications: XhttpH2LegacyApplicationDispatcher,
        process_cancellation: CancellationToken,
        policy: XhttpH2LegacyPolicy,
        entropy: Arc<dyn LegacyEntropy>,
    ) -> Self {
        Self {
            registry,
            applications,
            process_cancellation,
            policy,
            response: LegacyResponsePlan::from_xhttp(plan),
            entropy,
        }
    }

    /// # Errors
    ///
    /// Returns `XhttpH2LegacyError` if validation, state transition, or transport execution fails.
    pub async fn handle(
        &self,
        legacy: XhttpH2LegacyRequest,
    ) -> Result<(), XhttpH2LegacyError> {
        let padding_eligible = legacy.context().stream_up_padding_eligible();
        let (kind, request, respond, response_headers) = legacy.into_parts();
        #[cfg(any(test, feature = "test-support"))]
        let test_trace = request.extensions().get::<Arc<RequestTrace>>().cloned();
        let result = match kind {
            XhttpH2LegacyKind::StreamOne => {
                self.handle_stream_one(request, respond, response_headers)
                    .await
            }
            XhttpH2LegacyKind::StreamUp { session_id } => {
                self.handle_stream_up(
                    session_id,
                    request,
                    respond,
                    response_headers,
                    padding_eligible,
                )
                .await
            }
            XhttpH2LegacyKind::StreamDown { session_id } => {
                let aligned_data_frame = request
                    .extensions()
                    .get::<crate::xhttp_h2_connection::XhttpH2AlignedDataFrame>()
                    .map(|ext| ext.0);
                self.handle_stream_down(
                    session_id,
                    respond,
                    response_headers,
                    aligned_data_frame,
                    #[cfg(any(test, feature = "test-support"))]
                    test_trace.clone(),
                )
                .await
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if let (Some(trace), Err(error)) = (&test_trace, &result) {
            trace.returned_debug(&format!("{error:?}"));
        }
        result
    }

    pub fn close(&self) {
        self.registry.close_all();
    }

    #[cfg(feature = "transport-xhttp")]
    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation, state transition, or transport execution fails.
    pub fn h1_stream_up(
        &self,
        session_id: &str,
        padding_eligible: bool,
        peer: Option<SocketAddr>,
    ) -> Result<(tokio::io::DuplexStream, H1UploadOwner), XhttpSessionRegistryError> {
        use tokio::io::AsyncWriteExt;

        let (session, connection) = tokio::io::duplex(64 * 1024);
        let (read, mut write) = tokio::io::split(session);
        let upload_finished = Arc::new(AtomicBool::new(false));
        let reader = LegacyUploadReader {
            source: LegacyUploadSource::H1 { read, finished: Arc::clone(&upload_finished) },
            current: Bytes::new(),
            peer,
            control: LegacySessionControl::new(),
            terminal: None,
        };
        let lease = self.registry.register_stream_up(session_id, reader)?;
        let control = lease.control().clone();
        let lease_for_payload = lease.clone();
        let guard = LegacyRequestGuard::post(lease, &self.process_cancellation);
        let boundary = control.upload_boundary();
        let response = self.response;
        let entropy = Arc::clone(&self.entropy);
        let stop = self.process_cancellation.clone();
        let response_owner = Box::pin(async move {
            let padding = async {
                if !padding_eligible || response.stream_up_server_secs.to <= 0 {
                    return std::future::pending().await;
                }
                loop {
                    let mut remaining = usize::try_from(
                        sample_range(response.padding_bytes, entropy.as_ref()).map_err(io::Error::other)?,
                    ).map_err(io::Error::other)?;
                    while remaining > 0 {
                        let bytes = remaining.min(LEGACY_PADDING_CHUNK.len());
                        let chunk = LEGACY_PADDING_CHUNK
                            .get(..bytes)
                            .unwrap_or(&LEGACY_PADDING_CHUNK);
                        write.write_all(chunk).await?;
                        remaining -= bytes;
                    }
                    sleep(sample_duration(response.stream_up_server_secs, entropy.as_ref()).map_err(io::Error::other)?)
                        .await;
                }
            };
            tokio::select! {
                biased;
                () = control.cancelled() => {}
                () = stop.cancelled() => {}
                result = padding => return result,
            }
            if control.error_termination() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            write.shutdown().await?;
            guard.post_sent();
            Ok(())
        });
        Ok((
            connection,
            H1UploadOwner {
                boundary,
                upload_finished: Some(upload_finished),
                on_first_payload: Some(Box::new(move || lease_for_payload.mark_stream_up_payload())),
                response_owner: Some(response_owner),
            },
        ))
    }

    pub(super) async fn handle_stream_one(
        &self,
        request: http::Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
    ) -> Result<(), XhttpH2LegacyError> {
        #[cfg(any(test, feature = "test-support"))]
        let test_trace = request.extensions().get::<Arc<RequestTrace>>().cloned();
        let control = LegacySessionControl::new();
        let _request_guard = LegacyStreamOneGuard::new(control.clone());
        let (upload_sender, mut upload) = legacy_upload_channel(self.policy.channel_capacity, &control);
        upload.peer = request
            .extensions()
            .get::<XhttpRequestPeer>()
            .and_then(|peer| peer.0);
        let (mut downlink, downlink_receiver) =
            legacy_downlink_channel(self.policy.channel_capacity, &control);
        let aligned_data_frame = request
            .extensions()
            .get::<crate::xhttp_h2_connection::XhttpH2AlignedDataFrame>()
            .map(|ext| ext.0);
        downlink.set_preferred_write_chunk(aligned_data_frame);
        let application = XhttpH2LegacyApplication::new(upload, downlink, control.clone());
        if let Err(error) = self.applications.try_dispatch(application) {
            return reject_dispatch(respond, &response_headers, error);
        }

        let response_stream = start_legacy_response(
            respond,
            response_headers,
            self.response.include_sse_content_type,
        );
        let response_stream = response_stream?;
        let upload = pump_upload_body(
            request.into_body(),
            upload_sender,
            control.clone(),
            self.process_cancellation.clone(),
            self.policy.cancellation_poll_interval,
            None,
            #[cfg(any(test, feature = "test-support"))]
            test_trace.clone(),
        );
        let downlink = pump_downlink_response(
            response_stream,
            downlink_receiver,
            control.clone(),
            self.process_cancellation.clone(),
            self.policy.cancellation_poll_interval,
            #[cfg(any(test, feature = "test-support"))]
            test_trace.clone(),
        );
        #[cfg(feature = "transport-xhttp")]
        let boundary = control.upload_boundary();
        #[cfg(feature = "transport-xhttp")]
        let upload = boundary.duplex_request(upload);
        let (upload_result, downlink_result) = tokio::join!(upload, downlink);
        control.cancel();
        #[cfg(any(test, feature = "test-support"))]
        if let Some(trace) = &test_trace {
            trace.select_failure(if upload_result.is_err() {
                "upload"
            } else {
                "downlink"
            });
        }
        #[cfg(feature = "transport-xhttp")]
        let upload_result = upload_result.and_then(|n| check_consumption(&control, n));
        upload_result?;
        downlink_result
    }

    pub(super) async fn handle_stream_up(
        &self,
        session_id: Box<str>,
        request: http::Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        padding_eligible: bool,
    ) -> Result<(), XhttpH2LegacyError> {
        #[cfg(any(test, feature = "test-support"))]
        let test_trace = request.extensions().get::<Arc<RequestTrace>>().cloned();
        let control = LegacySessionControl::new();
        let (upload_sender, mut upload) = legacy_upload_channel(self.policy.channel_capacity, &control);
        upload.peer = request
            .extensions()
            .get::<XhttpRequestPeer>()
            .and_then(|peer| peer.0);
        let lease = match self.registry.register_stream_up(&session_id, upload) {
            Ok(lease) => lease,
            Err(error) => return reject_admission(respond, &response_headers, &error),
        };
        let guard = LegacyRequestGuard::post(lease.clone(), &self.process_cancellation);

        let mut response_stream = start_legacy_response(respond, response_headers, false)?;
        let upload = pump_upload_body(
            request.into_body(),
            upload_sender,
            lease.control().clone(),
            self.process_cancellation.clone(),
            self.policy.cancellation_poll_interval,
            Some(lease.clone()),
            #[cfg(any(test, feature = "test-support"))]
            test_trace.clone(),
        );
        let response = hold_stream_up_response(
            &mut response_stream,
            (padding_eligible, self.response, self.policy.cancellation_poll_interval),
            Arc::clone(&self.entropy),
            lease.control().clone(),
            self.process_cancellation.clone(),
            #[cfg(any(test, feature = "test-support"))]
            test_trace.clone(),
        );
        // A split POST's own response can finish only after its request
        // has been checked. The GET uses a separate response owner.
        let (upload_result, response_result) = tokio::join!(upload, async {
            let held = response.await;
            if held.is_err() {
                lease.control().cancel_with_error();
            }
            held
        });
        #[cfg(feature = "transport-xhttp")]
        let upload_result = async {
            let n = upload_result?;
            check_consumption(lease.control(), n)?;
            if !lease.control().upload_boundary().confirm_post(n, &self.process_cancellation).await
                && !lease.control().error_termination()
            {
                lease.control().cancel_with_error();
                return Err(XhttpH2LegacyError::Upload("unconfirmed POST".into()));
            }
            Ok(())
        }.await;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(trace) = &test_trace {
            trace.select_failure(if upload_result.is_err() {
                "upload"
            } else {
                "post_hold"
            });
        }
        if let Err(error) = upload_result {
            response_stream.send_reset(h2::Reason::CANCEL);
            return Err(error);
        }
        response_result?;
        finish_legacy_response(&mut response_stream, lease.control())?;
        guard.post_sent();
        Ok(())
    }

    pub(super) async fn handle_stream_down(
        &self,
        session_id: Box<str>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        aligned_data_frame: Option<usize>,
        #[cfg(any(test, feature = "test-support"))] test_trace: Option<Arc<RequestTrace>>,
    ) -> Result<(), XhttpH2LegacyError> {
        let binding = match self.registry.claim_legacy_application(&session_id) {
            Ok(binding) => binding,
            Err(error) => return reject_admission(respond, &response_headers, &error),
        };
        let control = binding.control.clone();
        let (mut downlink, downlink_receiver) =
            legacy_downlink_channel(self.policy.channel_capacity, &control);
        downlink.set_preferred_write_chunk(aligned_data_frame);
        let lease = binding.lease;
        let download = LegacyRequestGuard::new(lease.clone());
        let application =
            XhttpH2LegacyApplication::new_unified(binding.upload, downlink, control.clone());
        if let Err(error) = self.applications.try_dispatch(application) {
            control.cancel_with_error();
            return reject_dispatch(respond, &response_headers, error);
        }

        let response_stream = start_legacy_response(
            respond,
            response_headers,
            self.response.include_sse_content_type,
        );
        let response_stream = response_stream?;
        let result = pump_downlink_response(
            response_stream,
            downlink_receiver,
            lease.control().clone(),
            self.process_cancellation.clone(),
            self.policy.cancellation_poll_interval,
            #[cfg(any(test, feature = "test-support"))]
            test_trace.clone(),
        )
        .await;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(trace) = &test_trace {
            trace.select_failure("downlink");
        }
        result?;
        download.download_sent();
        Ok(())
    }
}

#[cfg(feature = "transport-xhttp")]
fn check_consumption(
    control: &LegacySessionControl,
    submitted: u64,
) -> Result<(), XhttpH2LegacyError> {
    if control.surplus_after_terminal(submitted) {
        return Err(XhttpH2LegacyError::Upload("payload beyond request terminal".into()));
    }
    Ok(())
}

impl fmt::Debug for XhttpH2LegacyExecutor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2LegacyExecutor")
            .field("sessions", &self.registry.session_count())
            .field("policy", &self.policy)
            .field("response", &self.response)
            .finish_non_exhaustive()
    }
}
