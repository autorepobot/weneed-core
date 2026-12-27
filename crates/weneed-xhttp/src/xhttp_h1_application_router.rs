// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use weneed_reality_server_flight::CancellationToken;
use rustls::ServerConfig;
use tokio::runtime::Handle;
use weneed_config_adapter::{XhttpMode, XhttpPlan};

use crate::xhttp_application_request::{
    ExtractedMetadata, MetadataExtractionError, PacketPayloadError, XhttpApplicationRequestPlan,
    XhttpApplicationRequestPlanError,
};
use weneed_stream_transport::http1::{H1Header, H1RequestHead};
pub use crate::xhttp_h1_packet_backpressure::H1PacketBackpressureSnapshot;
use crate::xhttp_h1_packet_backpressure::{
    H1PacketAdmissionContext, H1PacketAdmissionLifetime, H1PacketBackpressureObserver,
};
use crate::xhttp_h1_server::{
    H1ServerEndpoint, H1ServerEndpointBuildError, H1ServerEndpointReport,
    H1ServerEndpointShutdownError, H1ServerHandler, H1ServerPolicy, H1ServerRequest,
    H1ServerResponse, H1ServerResponseStream, H1ServerSnapshot, H1ServerStreamEvent,
};
use crate::xhttp_h2_legacy::{LegacyDownlinkWriter, XhttpH2LegacyApplication};
use crate::xhttp_packet_application::{XhttpPacketApplication, XhttpPacketApplicationOutcome};
use crate::xhttp_session_registry::{
    XhttpH2ApplicationPolicy, XhttpSessionRegistry, XhttpSessionRegistryError,
    XhttpSessionRegistryPolicy, xhttp_registry_and_transition_policy,
};
#[cfg(feature = "transport-xhttp")]
use crate::{
    xhttp_h1_server::H1DuplexResponse,
    xhttp_h2_legacy::{XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyExecutor},
    xhttp_h2_request_envelope::{RequestHead, XhttpH2RequestEnvelope},
    hooks::DuplexDispatcher,
};

const APPLICATION_TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);
const H1_LEGACY_STREAM_CHANNEL_CAPACITY: usize = 8;
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// H1 adapter over the Core's common XHTTP request and session admission.
#[derive(Clone)]
pub struct XhttpH1PacketApplicationRouter {
    application: XhttpPacketApplication,
    packet_backpressure: Arc<H1PacketBackpressureObserver>,
    target: H1ApplicationTarget,
    include_sse_content_type: bool,
}

#[derive(Clone)]
enum H1ApplicationTarget {
    Queue(XhttpH1LegacyApplicationQueue),
    #[cfg(feature = "transport-xhttp")]
    Core(Box<CoreApplicationTarget>),
}

#[cfg(feature = "transport-xhttp")]
#[derive(Clone)]
struct CoreApplicationTarget {
    envelope: XhttpH2RequestEnvelope,
    legacy: XhttpH2LegacyApplicationDispatcher,
    native_mode: Option<XhttpMode>,
    duplex: DuplexDispatcher,
    stream_upload: XhttpH2LegacyExecutor,
}

struct PreparedXhttpH1PacketApplication {
    request_plan: XhttpApplicationRequestPlan,
    application_policy: XhttpH2ApplicationPolicy,
    include_sse_content_type: bool,
}

/// One response-committed H1 XHTTP application session.
pub struct XhttpH1VlessApplication {
    inner: XhttpH2LegacyApplication,
}

impl XhttpH1VlessApplication {
    fn legacy(application: XhttpH2LegacyApplication) -> Self {
        Self { inner: application }
    }

    pub fn into_inner(self) -> XhttpH2LegacyApplication {
        self.inner
    }
}

impl fmt::Debug for XhttpH1VlessApplication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH1VlessApplication")
            .field("kind", &"legacy")
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct XhttpH1LegacyApplicationQueue {
    inner: Arc<Mutex<XhttpH1LegacyApplicationQueueState>>,
    capacity: usize,
}

struct XhttpH1LegacyApplicationQueueState {
    closed: bool,
    ready: VecDeque<XhttpH2LegacyApplication>,
}

impl XhttpH1LegacyApplicationQueue {
    fn new(capacity: usize) -> Self {
        debug_assert!(capacity > 0);
        Self {
            inner: Arc::new(Mutex::new(XhttpH1LegacyApplicationQueueState {
                closed: false,
                ready: VecDeque::new(),
            })),
            capacity,
        }
    }

    fn push_or_close(&self, application: XhttpH2LegacyApplication) {
        #[cfg(feature = "transport-xhttp")]
        application.control().upload_boundary().enqueue_application();
        let rejected = {
            let mut state = self.lock();
            state.ready.retain(|candidate| !candidate.is_cancelled());
            if state.closed || state.ready.len() >= self.capacity {
                Some(application)
            } else {
                state.ready.push_back(application);
                None
            }
        };
        if let Some(application) = rejected {
            application.control().mark_error_termination();
            application.close();
        }
    }

    fn pop(&self) -> Option<XhttpH2LegacyApplication> {
        let mut state = self.lock();
        while let Some(application) = state.ready.pop_front() {
            if !application.is_cancelled() {
                #[cfg(feature = "transport-xhttp")]
                application.control().upload_boundary().accept_queued();
                return Some(application);
            }
        }
        None
    }

    fn close(&self) {
        let applications = {
            let mut state = self.lock();
            state.closed = true;
            std::mem::take(&mut state.ready)
        };
        for pending in applications {
            pending.control().mark_error_termination();
            pending.close();
        }
    }

    fn len(&self) -> usize {
        self.lock()
            .ready
            .iter()
            .filter(|application| !application.is_cancelled())
            .count()
    }

    fn lock(&self) -> MutexGuard<'_, XhttpH1LegacyApplicationQueueState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
#[tokio::test]
async fn closing_the_h1_queue_rejects_already_admitted_requests() {
    let queue = XhttpH1LegacyApplicationQueue::new(1);
    let (application, control) = XhttpH2LegacyApplication::for_test(bytes::Bytes::new());
    queue.push_or_close(application);
    assert!(!control.is_cancelled());
    queue.close();
    assert!(control.is_cancelled() && control.error_termination());
}

#[cfg(all(test, feature = "transport-xhttp"))]
#[tokio::test]
async fn cancelling_a_queued_application_rejects_only_the_unclaimed_entry() {
    let queue = XhttpH1LegacyApplicationQueue::new(2);
    let (first, claimed) = XhttpH2LegacyApplication::for_test(bytes::Bytes::new());
    let (second, queued) = XhttpH2LegacyApplication::for_test(bytes::Bytes::new());
    queue.push_or_close(first);
    queue.push_or_close(second);
    let _owner = queue.pop().expect("first entry");
    claimed.cancel();
    queued.cancel();
    assert!(!claimed.error_termination());
    assert!(queued.error_termination());
    assert!(queue.pop().is_none());
}

impl XhttpH1PacketApplicationRouter {
    /// Creates the packet/reliable-or-legacy application inside the current Tokio
    /// runtime.
    ///
    /// # Errors
    ///
    /// Rejects every mode except explicit `packet-up`, invalid request plans,
    /// invalid internal application budgets, and construction outside Tokio.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH1ApplicationRouterBuildError> {
        let fallback_max = XhttpSessionRegistryPolicy::default().max_sessions_nonzero();
        let (registry_policy, _) = xhttp_registry_and_transition_policy(plan, fallback_max);
        Self::spawn_with_registry_policy(plan, cancellation, registry_policy)
    }

    /// Creates the packet application with an explicit internal session cap.
    /// This does not extend the public JSON or wire surface.
    ///
    /// # Errors
    ///
    /// Returns the same typed failures as [`Self::spawn`].
    pub fn spawn_with_registry_policy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH1ApplicationRouterBuildError> {
        let prepared = Self::prepare(plan)?;
        let registry = XhttpSessionRegistry::spawn_with_application_policy(
            cancellation,
            registry_policy,
            prepared.application_policy,
        )
        .map_err(|error| map_registry_build_error(&error))?;
        Ok(Self::new(
            XhttpPacketApplication::new(prepared.request_plan, registry),
            H1ApplicationTarget::Queue(XhttpH1LegacyApplicationQueue::new(
                registry_policy.max_sessions(),
            )),
            prepared.include_sse_content_type,
        ))
    }

    /// Binds a plain-TCP H1 endpoint whose packet registry is constructed on
    /// and owned by the endpoint runtime.
    ///
    /// # Errors
    ///
    /// Returns typed application-plan or endpoint startup failures.
    pub fn spawn_endpoint(
        address: SocketAddr,
        plan: &XhttpPlan,
        server_policy: H1ServerPolicy,
    ) -> Result<XhttpH1PacketServerEndpoint, XhttpH1PacketEndpointBuildError> {
        let fallback_max = XhttpSessionRegistryPolicy::default().max_sessions_nonzero();
        let (registry_policy, _) = xhttp_registry_and_transition_policy(plan, fallback_max);
        Self::spawn_endpoint_with_registry_policy(
            address,
            plan,
            server_policy,
            registry_policy,
        )
    }

    /// Binds a plain-TCP endpoint with an explicit internal session cap.
    ///
    /// # Errors
    ///
    /// Returns typed application-plan or endpoint startup failures.
    pub fn spawn_endpoint_with_registry_policy(
        address: SocketAddr,
        plan: &XhttpPlan,
        server_policy: H1ServerPolicy,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<XhttpH1PacketServerEndpoint, XhttpH1PacketEndpointBuildError> {
        Self::spawn_owned_endpoint(address, plan, server_policy, registry_policy, None)
    }

    /// Binds an ordinary-TLS H1 endpoint whose packet registry is constructed
    /// on and owned by the endpoint runtime.
    ///
    /// # Errors
    ///
    /// Returns typed application-plan, TLS-policy, or endpoint startup
    /// failures.
    pub fn spawn_tls_endpoint(
        address: SocketAddr,
        plan: &XhttpPlan,
        server_policy: H1ServerPolicy,
        tls_config: Arc<ServerConfig>,
        tls_handshake_timeout: Duration,
    ) -> Result<XhttpH1PacketServerEndpoint, XhttpH1PacketEndpointBuildError> {
        let fallback_max = XhttpSessionRegistryPolicy::default().max_sessions_nonzero();
        let (registry_policy, _) = xhttp_registry_and_transition_policy(plan, fallback_max);
        Self::spawn_tls_endpoint_with_registry_policy(
            address,
            plan,
            server_policy,
            tls_config,
            tls_handshake_timeout,
            registry_policy,
        )
    }

    /// Binds an ordinary-TLS H1 endpoint with an explicit internal session
    /// cap.
    ///
    /// # Errors
    ///
    /// Returns typed application-plan, TLS-policy, or endpoint startup
    /// failures.
    pub fn spawn_tls_endpoint_with_registry_policy(
        address: SocketAddr,
        plan: &XhttpPlan,
        server_policy: H1ServerPolicy,
        tls_config: Arc<ServerConfig>,
        tls_handshake_timeout: Duration,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<XhttpH1PacketServerEndpoint, XhttpH1PacketEndpointBuildError> {
        Self::spawn_owned_endpoint(
            address,
            plan,
            server_policy,
            registry_policy,
            Some((tls_config, tls_handshake_timeout)),
        )
    }

    fn spawn_owned_endpoint(
        address: SocketAddr,
        plan: &XhttpPlan,
        server_policy: H1ServerPolicy,
        registry_policy: XhttpSessionRegistryPolicy,
        tls: Option<(Arc<ServerConfig>, Duration)>,
    ) -> Result<XhttpH1PacketServerEndpoint, XhttpH1PacketEndpointBuildError> {
        let server_policy = server_policy.watch_streaming_peer();
        let prepared = Self::prepare(plan).map_err(XhttpH1PacketEndpointBuildError::Application)?;
        let published = Arc::new(OnceLock::new());
        let owner_published = Arc::clone(&published);
        let handler_factory = move |runtime, cancellation| {
            let router =
                Self::spawn_prepared_on_runtime(prepared, cancellation, registry_policy, runtime);
            let _ = owner_published.set(router.clone());
            router
        };
        let endpoint = match tls {
            None => H1ServerEndpoint::spawn_with_handler_factory(
                address,
                handler_factory,
                server_policy,
            ),
            Some((config, handshake_timeout)) => H1ServerEndpoint::spawn_tls_with_handler_factory(
                address,
                handler_factory,
                server_policy,
                config,
                handshake_timeout,
            ),
        }
        .map_err(XhttpH1PacketEndpointBuildError::Endpoint)?;
        let Some(router) = published.get().cloned() else {
            drop(endpoint);
            return Err(XhttpH1PacketEndpointBuildError::Application(
                XhttpH1ApplicationRouterBuildError::ApplicationInitialization,
            ));
        };
        Ok(XhttpH1PacketServerEndpoint { endpoint, router })
    }

    fn prepare(
        plan: &XhttpPlan,
    ) -> Result<PreparedXhttpH1PacketApplication, XhttpH1ApplicationRouterBuildError> {
        if plan.mode() != XhttpMode::PacketUp {
            return Err(XhttpH1ApplicationRouterBuildError::UnsupportedMode);
        }
        let (request_plan, packet_limits) = XhttpApplicationRequestPlan::from_config(plan)?;
        let fallback_max = XhttpSessionRegistryPolicy::default().max_sessions_nonzero();
        let (_, transition_timeout) = if plan.native_inbound_limits().is_some() {
            xhttp_registry_and_transition_policy(plan, fallback_max)
        } else {
            (
                XhttpSessionRegistryPolicy::default(),
                APPLICATION_TRANSITION_TIMEOUT,
            )
        };
        let application_policy =
            XhttpH2ApplicationPolicy::new(packet_limits, transition_timeout)
                .map_err(|_| XhttpH1ApplicationRouterBuildError::ApplicationPolicy)?;
        Ok(PreparedXhttpH1PacketApplication {
            request_plan,
            application_policy,
            include_sse_content_type: !plan.no_sse_header(),
        })
    }

    fn spawn_prepared_on_runtime(
        prepared: PreparedXhttpH1PacketApplication,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
        runtime: Handle,
    ) -> Self {
        let registry = XhttpSessionRegistry::spawn_on_runtime(
            runtime,
            cancellation,
            registry_policy,
            prepared.application_policy,
        );
        Self::new(
            XhttpPacketApplication::new(prepared.request_plan, registry),
            H1ApplicationTarget::Queue(XhttpH1LegacyApplicationQueue::new(
                registry_policy.max_sessions(),
            )),
            prepared.include_sse_content_type,
        )
    }

    fn new(
        application: XhttpPacketApplication,
        target: H1ApplicationTarget,
        include_sse_content_type: bool,
    ) -> Self {
        Self {
            application,
            packet_backpressure: Arc::new(H1PacketBackpressureObserver::default()),
            target,
            include_sse_content_type,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn for_listener(
        plan: &XhttpPlan,
        envelope: XhttpH2RequestEnvelope,
        legacy: XhttpH2LegacyApplicationDispatcher,
        duplex: DuplexDispatcher,
        stream_upload: XhttpH2LegacyExecutor,
    ) -> Self {
        Self::new(
            envelope.packet_application(),
            H1ApplicationTarget::Core(Box::new(CoreApplicationTarget {
                envelope,
                legacy,
                native_mode: plan.native().is_some().then(|| plan.mode()),
                duplex,
                stream_upload,
            })),
            !plan.no_sse_header(),
        )
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.application.registry().session_count()
    }

    /// Synchronously closes admission and every logical packet session.
    pub fn close(&self) {
        match &self.target {
            H1ApplicationTarget::Queue(queue) => queue.close(),
            #[cfg(feature = "transport-xhttp")]
            H1ApplicationTarget::Core(_) => {}
        }
        self.application.registry().close_all();
    }

    /// Transfers any response-committed H1 VLESS application.
    ///
    /// # Errors
    ///
    /// Returns a terminal registry claim failure. `Ok(None)` means no
    /// application is ready at this instant.
    pub fn take_ready_vless_application(
        &self,
    ) -> Result<Option<XhttpH1VlessApplication>, XhttpSessionRegistryError> {
        let legacy = match &self.target {
            H1ApplicationTarget::Queue(queue) => queue.pop(),
            #[cfg(feature = "transport-xhttp")]
            H1ApplicationTarget::Core(_) => return Ok(None),
        };
        Ok(legacy.map(XhttpH1VlessApplication::legacy))
    }

    fn route_legacy_stream_down(
        &self,
        session_id: &str,
        headers: HeaderMap,
        effective_max_plaintext: Option<usize>,
    ) -> H1ServerResponse {
        let binding = match self
            .application
            .registry()
            .claim_legacy_application(session_id)
        {
            Ok(binding) => binding,
            Err(error) => return empty_response(legacy_admission_status(&error), false),
        };
        let control = binding.control.clone();
        let lease = binding.lease.clone();
        let (events, mut body) = H1ServerResponseStream::channel(H1_LEGACY_STREAM_CHANNEL_CAPACITY);
        let preferred_write_chunk =
            effective_max_plaintext.map(crate::xhttp_h1_server::max_h1_chunk_body_for_record);
        let downlink =
            LegacyDownlinkWriter::for_h1_with_chunk_limit(events.clone(), &control, preferred_write_chunk);
        let application = XhttpH2LegacyApplication::new_unified(binding.upload, downlink, control.clone());
        match &self.target {
            H1ApplicationTarget::Queue(queue) => {
                let queue = queue.clone();
                body.set_ready_callback(move |committed| {
                    if committed {
                        queue.push_or_close(application);
                    } else {
                        application.close();
                    }
                });
            }
            #[cfg(feature = "transport-xhttp")]
            H1ApplicationTarget::Core(target) => {
                let legacy = target.legacy.clone();
                let rejected = control.clone();
                body.after_ready(move || {
                    if legacy.try_dispatch(application).is_err() {
                        rejected.cancel_with_error();
                    }
                });
            }
        }
        #[cfg(feature = "transport-xhttp")]
        body.abort_on(control.upload_boundary().response_aborted().clone());
        body.check_before_end(async move {
            #[cfg(feature = "transport-xhttp")]
            control.before_download_end().await;
            !control.error_termination()
        });
        body.set_response_end_callback(move |end| {
            use crate::xhttp_h1_server::StreamEnd;
            let session = lease.control();
            match end {
                StreamEnd::Flushed if !session.is_cancelled() && !session.error_termination() => {
                    lease.finish_download();
                    return;
                }
                StreamEnd::BeforeReady => session.mark_error_termination(),
                #[cfg(feature = "transport-xhttp")]
                StreamEnd::Interrupted => session.download_lost(),
                _ => {}
            }
            lease.cancel();
        });
        if events.try_send(H1ServerStreamEvent::Ready).is_err() {
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR, true);
        }
        drop(events);

        let Ok(headers) = self.streaming_headers(headers, true) else {
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR, true);
        };
        H1ServerResponse::streaming(StatusCode::OK.as_u16(), headers, body)
    }

    fn streaming_headers(&self, mut headers: HeaderMap, body_is_downlink: bool) -> Result<Vec<H1Header>, ()> {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(X_ACCEL_BUFFERING, HeaderValue::from_static("no"));
        if body_is_downlink && self.include_sse_content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        }
        self.convert_response_headers(&headers)
    }

    fn convert_response_headers(&self, headers: &HeaderMap) -> Result<Vec<H1Header>, ()> {
        #[cfg(not(feature = "transport-xhttp"))]
        let _ = self;
        headers.iter().map(|(name, value)| {
            #[cfg(feature = "transport-xhttp")]
            let name = match &self.target {
                H1ApplicationTarget::Core(target) => target.envelope.h1_response_header_name(name),
                H1ApplicationTarget::Queue(_) => name.as_str(),
            };
            #[cfg(not(feature = "transport-xhttp"))]
            let name = name.as_str();
            H1Header::new(name, value.as_bytes().to_vec()).map_err(|_| ())
        }).collect()
    }

    fn response_empty_with_headers(&self, status: StatusCode, headers: &HeaderMap) -> H1ServerResponse {
        match self.convert_response_headers(headers) {
            Ok(headers) => H1ServerResponse::new(status.as_u16(), headers, Vec::new(), false),
            Err(()) => empty_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        }
    }

    async fn route(
        &self,
        request: H1ServerRequest,
        lifetime: Option<H1PacketAdmissionLifetime>,
        effective_max_plaintext: Option<usize>,
    ) -> H1ServerResponse {
        let Ok(head) = convert_request_head(request.head()) else {
            return empty_response(StatusCode::BAD_REQUEST, false);
        };
        let method = head.method();
        let uri = head.uri();
        let headers = head.headers();
        let response_headers = match &self.target {
            H1ApplicationTarget::Queue(_) => HeaderMap::new(),
            #[cfg(feature = "transport-xhttp")]
            H1ApplicationTarget::Core(target) => {
                let request_line_bytes = request.head().method().len() + request.head().target().len()
                    + 2 + "HTTP/1.1\r\n".len();
                match target.envelope.validate_head_with_request_line(&head, Some(request_line_bytes)) {
                    RequestHead::Valid { headers, .. } => headers,
                    RequestHead::Empty { headers, status } => {
                        return self.response_empty_with_headers(status, &headers);
                    }
                }
            }
        };
        let metadata = match self.application.plan().extract_metadata(uri, headers) {
            Ok(metadata) => metadata,
            Err(MetadataExtractionError::PathMismatch) => {
                return empty_response(StatusCode::NOT_FOUND, false);
            }
            Err(MetadataExtractionError::Malformed) => {
                return empty_response(StatusCode::BAD_REQUEST, false);
            }
        };
        if let Some(status) = self.application.plan().native_role_rejection(method, &metadata) {
            return self.response_empty_with_headers(status, &response_headers);
        }
        let packet_sequence_present = !metadata.sequence.is_empty();
        if method == Method::GET && !packet_sequence_present && !metadata.session_id.is_empty() {
            return self.route_legacy_stream_down(
                &metadata.session_id,
                response_headers,
                effective_max_plaintext,
            );
        }
        let is_uplink = method != Method::GET || packet_sequence_present;
        if !is_uplink || metadata.session_id.is_empty() || !packet_sequence_present {
            return empty_response(StatusCode::BAD_REQUEST, false);
        }
        self.route_packet_up(
            request,
            metadata,
            head.into_parts().0.headers,
            response_headers,
            lifetime,
        )
        .await
    }

    async fn route_packet_up(
        &self,
        request: H1ServerRequest,
        metadata: ExtractedMetadata,
        headers: HeaderMap,
        response_headers: HeaderMap,
        lifetime: Option<H1PacketAdmissionLifetime>,
    ) -> H1ServerResponse {
        let payload = match self.application.plan().finite_packet(&headers, request.body()) {
            Ok(payload) => payload,
            Err(PacketPayloadError::Malformed) => {
                return empty_response(StatusCode::BAD_REQUEST, false);
            }
            Err(PacketPayloadError::TooLarge) => {
                return empty_response(StatusCode::PAYLOAD_TOO_LARGE, false);
            }
            Err(PacketPayloadError::AllocationFailed) => {
                return empty_response(StatusCode::INTERNAL_SERVER_ERROR, true);
            }
        };
        // The validated payload and converted headers are owned. Release the
        // original request body before an admission wait can retain both.
        let peer = match &self.target {
            H1ApplicationTarget::Queue(_) => request.peer(),
            #[cfg(feature = "transport-xhttp")]
            H1ApplicationTarget::Core(target) => target.envelope.resolve_request_peer(
                request.endpoint(),
                request.peer(),
                &headers,
            ),
        };
        drop(request);
        let response = if let Some(lifetime) = lifetime.as_ref() {
            let mut response = self.application
                .admit_packet_up_h1(
                    metadata,
                    payload,
                    response_headers,
                    H1PacketAdmissionContext {
                        observation: &self.packet_backpressure,
                        lifetime,
                    },
                    peer,
                )
                .await;
            if response.waiting_for_space() {
                tokio::select! {
                    biased;
                    () = lifetime.forced.cancelled() => return empty_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                    () = tokio::time::sleep_until(lifetime.deadline.into()) => return empty_response(StatusCode::REQUEST_TIMEOUT, true),
                    () = response.finish_on_wire() => {}
                }
            }
            response
        } else {
            // Direct handler callers without an owned request lifetime keep
            // the old immediate admission; only the real H1 owner may wait.
            self.application
                .admit_packet_up(metadata, payload, response_headers, peer)
                .await
        };
        let (status, headers, outcome) = response.into_parts();
        let close = matches!(outcome, XhttpPacketApplicationOutcome::Rejected)
            && status == StatusCode::INTERNAL_SERVER_ERROR;
        let Ok(headers) = self.convert_response_headers(&headers) else {
            return empty_response(StatusCode::INTERNAL_SERVER_ERROR, true);
        };
        H1ServerResponse::new(status.as_u16(), headers, Vec::new(), close)
    }
}

impl H1ServerHandler for XhttpH1PacketApplicationRouter {
    type Future = Pin<Box<dyn Future<Output = H1ServerResponse> + Send + 'static>>;

    fn handle(&self, request: H1ServerRequest) -> Self::Future {
        let router = self.clone();
        Box::pin(async move { router.route(request, None, None).await })
    }

    #[cfg(feature = "transport-xhttp")]
    fn open_duplex(&self, head: &H1RequestHead) -> Option<H1DuplexResponse> {
        self.open_duplex_from_endpoint(head, None, None)
    }

    #[cfg(feature = "transport-xhttp")]
    fn open_duplex_from(&self, head: &H1RequestHead, peer: Option<SocketAddr>) -> Option<H1DuplexResponse> {
        self.open_duplex_from_endpoint(head, peer, None)
    }

    #[cfg(feature = "transport-xhttp")]
    fn open_duplex_from_endpoint(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) -> Option<H1DuplexResponse> {
        self.open_duplex_from_endpoint_with_record_budget(head, peer, endpoint, None)
    }

    #[cfg(feature = "transport-xhttp")]
    fn open_duplex_from_endpoint_with_record_budget(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        effective_max_plaintext: Option<usize>,
    ) -> Option<H1DuplexResponse> {
        use weneed_stream_transport::http1::H1Version;
        use crate::xhttp_h2_connection::XhttpH2ApplicationDispatchError;

        let H1ApplicationTarget::Core(target) = &self.target else { return None; };
        let mode = target.native_mode?;
        if mode == XhttpMode::PacketUp {
            return None;
        }
        let reject = |status| H1DuplexResponse::Rejected(empty_response(status, true));
        if head.version() != H1Version::Http11 {
            return Some(reject(StatusCode::HTTP_VERSION_NOT_SUPPORTED));
        }
        let Ok(request) = convert_request_head(head) else {
            return Some(reject(StatusCode::BAD_REQUEST));
        };
        let request_line = head.method().len() + head.target().len() + 2 + "HTTP/1.1\r\n".len();
        let (headers, padding_eligible) = match target.envelope.validate_head_with_request_line(&request, Some(request_line)) {
            RequestHead::Valid { headers, stream_up_padding_eligible } => (headers, stream_up_padding_eligible),
            RequestHead::Empty { headers, status } => {
                return Some(H1DuplexResponse::Rejected(self.response_empty_with_headers(status, &headers)));
            }
        };
        let plan = self.application.plan();
        let metadata = match plan.extract_metadata(request.uri(), request.headers()) {
            Ok(metadata) => metadata,
            Err(MetadataExtractionError::PathMismatch) => return Some(reject(StatusCode::NOT_FOUND)),
            Err(MetadataExtractionError::Malformed) => return Some(reject(StatusCode::BAD_REQUEST)),
        };
        if (*request.method() == Method::GET && mode != XhttpMode::StreamOne)
            || (mode == XhttpMode::Auto && !metadata.sequence.is_empty())
        {
            return None;
        }
        if let Some(status) = plan.native_role_rejection(request.method(), &metadata) {
            return Some(reject(status));
        }
        if !metadata.sequence.is_empty() || (mode == XhttpMode::StreamOne && !metadata.session_id.is_empty()) {
            return Some(reject(StatusCode::BAD_REQUEST));
        }
        let peer = target
            .envelope
            .resolve_request_peer(endpoint, peer, request.headers());
        let stream_up = !metadata.session_id.is_empty();
        let Ok(headers) = self.streaming_headers(headers, !stream_up) else {
            return Some(reject(StatusCode::INTERNAL_SERVER_ERROR));
        };
        if stream_up {
            return Some(match target.stream_upload.h1_stream_up(&metadata.session_id, padding_eligible, peer) {
                Ok((connection, owner)) => {
                    H1DuplexResponse::Accepted { headers, connection, upload_owner: owner }
                }
                Err(error) => reject(legacy_admission_status(&error)),
            });
        }
        let preferred_write_chunk =
            effective_max_plaintext.map(crate::xhttp_h1_server::max_h1_chunk_body_for_record);
        let duplex_capacity =
            weneed_platform_net::aligned_read_len(64 * 1024, preferred_write_chunk);
        let (application, connection) = tokio::io::duplex(duplex_capacity);
        let boundary = crate::upload_boundary::UploadBoundary::default();
        Some(match (target.duplex)(application, boundary.clone(), peer, preferred_write_chunk) {
            Ok(()) => H1DuplexResponse::Accepted {
                headers,
                connection,
                upload_owner: crate::xhttp_h1_server::H1UploadOwner {
                    boundary,
                    upload_finished: None,
                    on_first_payload: None,
                    response_owner: None,
                },
            },
            Err(XhttpH2ApplicationDispatchError::Full | XhttpH2ApplicationDispatchError::Closed) =>
                reject(StatusCode::SERVICE_UNAVAILABLE),
        })
    }

    fn handle_with_lifetime(
        &self,
        request: H1ServerRequest,
        deadline: std::time::Instant,
        forced: CancellationToken,
    ) -> Self::Future {
        self.handle_with_lifetime_and_record_budget(request, deadline, forced, None)
    }

    fn handle_with_lifetime_and_record_budget(
        &self,
        request: H1ServerRequest,
        deadline: std::time::Instant,
        forced: CancellationToken,
        effective_max_plaintext: Option<usize>,
    ) -> Self::Future {
        let router = self.clone();
        Box::pin(async move {
            router
                .route(
                    request,
                    Some(H1PacketAdmissionLifetime { deadline, forced }),
                    effective_max_plaintext,
                )
                .await
        })
    }

    fn shutdown(&self) {
        self.close();
    }
}

/// Plain-TCP packet/downlink endpoint retaining both transport and application
/// owners.
pub struct XhttpH1PacketServerEndpoint {
    endpoint: H1ServerEndpoint,
    router: XhttpH1PacketApplicationRouter,
}

impl XhttpH1PacketServerEndpoint {
    #[must_use]
    pub const fn local_address(&self) -> SocketAddr {
        self.endpoint.local_address()
    }

    #[must_use]
    pub fn snapshot(&self) -> H1ServerSnapshot {
        self.endpoint.snapshot()
    }

    #[must_use]
    pub fn packet_backpressure_snapshot(&self) -> H1PacketBackpressureSnapshot {
        self.router.packet_backpressure.snapshot()
    }

    /// Observes future physical connection ends without retaining their owners.
    /// Attach before exposing the endpoint address to clients.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_connection_diagnostics(
        &self,
        diagnostics: Arc<crate::xhttp_h1_server::H1ServerConnectionDiagnostics>,
    ) {
        self.endpoint.set_connection_diagnostics(diagnostics);
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.router.session_count()
    }

    /// Transfers any response-committed H1 application for VLESS dispatch.
    ///
    /// # Errors
    ///
    /// Returns a terminal registry claim failure. `Ok(None)` means no
    /// application is ready at this instant.
    pub fn take_ready_vless_application(
        &self,
    ) -> Result<Option<XhttpH1VlessApplication>, XhttpSessionRegistryError> {
        self.router.take_ready_vless_application()
    }

    pub fn begin_draining(&self) {
        self.endpoint.begin_draining();
    }

    pub fn force_shutdown(&self) {
        self.endpoint.force_shutdown();
    }

    /// Drains transport work, closes the packet registry, and joins the owner.
    ///
    /// # Errors
    ///
    /// Returns a redacted endpoint owner-panic failure.
    pub fn shutdown(self) -> Result<XhttpH1PacketEndpointReport, H1ServerEndpointShutdownError> {
        let transport = self.endpoint.shutdown()?;
        Ok(XhttpH1PacketEndpointReport {
            transport,
            live_sessions: self.router.session_count(),
            packet_backpressure: self.router.packet_backpressure.snapshot(),
        })
    }
}

impl fmt::Debug for XhttpH1PacketServerEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH1PacketServerEndpoint")
            .field("local_address", &self.local_address())
            .field("snapshot", &self.snapshot())
            .field("session_count", &self.session_count())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH1PacketEndpointReport {
    transport: H1ServerEndpointReport,
    live_sessions: usize,
    packet_backpressure: H1PacketBackpressureSnapshot,
}

impl XhttpH1PacketEndpointReport {
    #[must_use]
    pub const fn transport(self) -> H1ServerEndpointReport {
        self.transport
    }

    #[must_use]
    pub const fn live_sessions(self) -> usize {
        self.live_sessions
    }

    #[must_use]
    pub const fn packet_backpressure(self) -> H1PacketBackpressureSnapshot {
        self.packet_backpressure
    }
}

impl fmt::Debug for XhttpH1PacketApplicationRouter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH1PacketApplicationRouter")
            .field("session_count", &self.session_count())
            .field(
                "ready_legacy_applications",
                &match &self.target {
                    H1ApplicationTarget::Queue(queue) => queue.len(),
                    #[cfg(feature = "transport-xhttp")]
                    H1ApplicationTarget::Core(_) => 0,
                },
            )
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XhttpH1ApplicationRouterBuildError {
    UnsupportedMode,
    RequestPlan(XhttpApplicationRequestPlanError),
    ApplicationPolicy,
    RuntimeUnavailable,
    ApplicationInitialization,
}

impl fmt::Display for XhttpH1ApplicationRouterBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMode => formatter
                .write_str("the H1 packet application requires explicit XHTTP packet-up mode"),
            Self::RequestPlan(error) => write!(formatter, "invalid XHTTP request plan: {error}"),
            Self::ApplicationPolicy => {
                formatter.write_str("invalid H1 XHTTP application execution policy")
            }
            Self::RuntimeUnavailable => {
                formatter.write_str("the H1 XHTTP application requires an active Tokio runtime")
            }
            Self::ApplicationInitialization => {
                formatter.write_str("the H1 XHTTP application registry could not be initialized")
            }
        }
    }
}

impl Error for XhttpH1ApplicationRouterBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RequestPlan(error) => Some(error),
            Self::UnsupportedMode
            | Self::ApplicationPolicy
            | Self::RuntimeUnavailable
            | Self::ApplicationInitialization => None,
        }
    }
}

impl From<XhttpApplicationRequestPlanError> for XhttpH1ApplicationRouterBuildError {
    fn from(error: XhttpApplicationRequestPlanError) -> Self {
        Self::RequestPlan(error)
    }
}

#[derive(Debug)]
pub enum XhttpH1PacketEndpointBuildError {
    Application(XhttpH1ApplicationRouterBuildError),
    Endpoint(H1ServerEndpointBuildError),
}

impl fmt::Display for XhttpH1PacketEndpointBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Application(error) => write!(formatter, "invalid H1 XHTTP application: {error}"),
            Self::Endpoint(error) => {
                write!(formatter, "failed to start H1 XHTTP endpoint: {error}")
            }
        }
    }
}

impl Error for XhttpH1PacketEndpointBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Application(error) => Some(error),
            Self::Endpoint(error) => Some(error),
        }
    }
}

fn map_registry_build_error(
    error: &XhttpSessionRegistryError,
) -> XhttpH1ApplicationRouterBuildError {
    if matches!(error, XhttpSessionRegistryError::NoTokioRuntime) {
        XhttpH1ApplicationRouterBuildError::RuntimeUnavailable
    } else {
        XhttpH1ApplicationRouterBuildError::ApplicationInitialization
    }
}

fn legacy_admission_status(error: &XhttpSessionRegistryError) -> StatusCode {
    match error {
        XhttpSessionRegistryError::InvalidSessionId => StatusCode::BAD_REQUEST,
        XhttpSessionRegistryError::ClientAuthForbidden => StatusCode::FORBIDDEN,
        XhttpSessionRegistryError::SessionCapacityExceeded
        | XhttpSessionRegistryError::PacketUp(crate::PacketUpServerError::Inbox(
            weneed_transport_core::PacketInboxError::PacketBudgetExceeded
            | weneed_transport_core::PacketInboxError::ByteBudgetExceeded,
        )) => StatusCode::SERVICE_UNAVAILABLE,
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

fn convert_request_head(request: &H1RequestHead) -> Result<Request<()>, ()> {
    let method = Method::from_bytes(request.method().as_bytes()).map_err(|_| ())?;
    let uri = request.target().parse::<Uri>().map_err(|_| ())?;
    let mut head = Request::new(());
    *head.method_mut() = method;
    *head.uri_mut() = uri;
    for header in request.headers() {
        let name = HeaderName::from_bytes(header.name().as_bytes()).map_err(|_| ())?;
        let value = HeaderValue::from_bytes(header.value()).map_err(|_| ())?;
        head.headers_mut().append(name, value);
    }
    Ok(head)
}

fn empty_response(status: StatusCode, close: bool) -> H1ServerResponse {
    H1ServerResponse::new(status.as_u16(), Vec::new(), Vec::new(), close)
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_application_router_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_packet_backpressure_tests.rs"]
mod backpressure_tests;
