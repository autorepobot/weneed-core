// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use weneed_config_adapter::{XhttpMode, XhttpPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::{PacketLimitsError, PacketUpAccept};

#[cfg(test)]
use crate::xhttp_application_request::{
    DEFAULT_COOKIE_MAX_NUM, DEFAULT_MAX_EACH_PACKET_BYTES, ParsedCookies, collect_indexed_cookies,
    decode_raw_url_base64,
};
use crate::xhttp_application_request::{
    ExtractedMetadata, MetadataExtractionError, PacketPayloadError, XhttpApplicationRequestPlan,
    XhttpApplicationRequestPlanError, XhttpRequestPeer, append_packet_payload_body,
    packet_payload_uses_body, trim_ascii_space,
};
use crate::xhttp_packet_application::{XhttpPacketApplication, XhttpPacketApplicationOutcome};
use crate::xhttp_session_registry::{
    XhttpH2ApplicationPolicy, XhttpSessionRegistry, XhttpSessionRegistryError,
    XhttpSessionRegistryPolicy, xhttp_registry_and_transition_policy,
};

const APPLICATION_TRANSITION_TIMEOUT: Duration = Duration::from_secs(30);

/// Request-level H2 router for packet-up and reliable stream-down.
///
/// This is deliberately not the public XHTTP listener. Its caller must first
/// validate the host and request padding and prepare any CORS/response-padding
/// headers. The router owns official metadata extraction, packet payload
/// bounds, packet admission/ACK, reliable controls, and the compatibility
/// firewall that returns every other request and its unread body unchanged.
#[derive(Clone)]
pub struct XhttpH2ApplicationRouter {
    packet_backpressure:
        std::sync::Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver>,
    endpoint_cancellation: CancellationToken,
    connection_cancellation: Option<CancellationToken>,
    application: XhttpPacketApplication,
}

pub struct PreparedXhttpH2ApplicationRouter {
    request_plan: XhttpApplicationRequestPlan,
    application_policy: XhttpH2ApplicationPolicy,
    default_registry_policy: XhttpSessionRegistryPolicy,
}

impl XhttpH2ApplicationRouter {
    #[must_use]
    pub fn with_packet_connection_cancellation(
        &self,
        token: Option<CancellationToken>,
    ) -> Self {
        let mut clone = self.clone();
        clone.connection_cancellation = token;
        clone
    }
    pub fn packet_backpressure_observer(
        &self,
    ) -> std::sync::Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver> {
        self.packet_backpressure.clone()
    }
    pub fn h2_packet_backpressure_snapshot(&self) -> crate::H2PacketBackpressureSnapshot {
        self.packet_backpressure.snapshot()
    }

    pub fn application_registry(&self) -> XhttpSessionRegistry {
        self.application.registry().clone()
    }

    /// Clone the shared packet application so the H3 router uses
    /// the same plan and registry without changing their behavior.
    #[cfg(any(feature = "experimental-h3", feature = "transport-xhttp"))]
    pub fn application_clone(&self) -> XhttpPacketApplication {
        self.application.clone()
    }

    /// Builds a request router and a matching bounded application registry.
    ///
    /// Official omitted server limits are normalized to one 1,000,000-byte
    /// packet and 30 buffered packets. Explicit invalid limits fail closed.
    /// No new JSON or wire setting is introduced.
    ///
    /// # Errors
    ///
    /// Returns a plan, packet-budget, or runtime construction error.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let prepared = Self::prepare_config(plan)?;
        Self::spawn_prepared(prepared, cancellation)
    }

    /// Builds a router with an explicit internal registry resource budget.
    ///
    /// `registry_policy` is an execution guard, not an Xray configuration or
    /// wire extension.
    ///
    /// # Errors
    ///
    /// Returns a plan, packet-budget, or runtime construction error.
    pub fn spawn_with_registry_policy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let prepared = Self::prepare_config(plan)?;
        Self::spawn_prepared_with_registry_policy(prepared, cancellation, registry_policy)
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn prepare_config(
        plan: &XhttpPlan,
    ) -> Result<PreparedXhttpH2ApplicationRouter, XhttpH2ApplicationRouterBuildError> {
        let (request_plan, packet_limits) = XhttpApplicationRequestPlan::from_config(plan)?;
        let fallback_max = XhttpSessionRegistryPolicy::default().max_sessions_nonzero();
        let (default_registry_policy, transition_timeout) = if plan.native_inbound_limits().is_some()
        {
            xhttp_registry_and_transition_policy(plan, fallback_max)
        } else {
            (
                XhttpSessionRegistryPolicy::default(),
                APPLICATION_TRANSITION_TIMEOUT,
            )
        };
        let application_policy =
            XhttpH2ApplicationPolicy::new(packet_limits, transition_timeout)?;
        Ok(PreparedXhttpH2ApplicationRouter {
            request_plan,
            application_policy,
            default_registry_policy,
        })
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_prepared(
        prepared: PreparedXhttpH2ApplicationRouter,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let registry_policy = prepared.default_registry_policy;
        Self::spawn_prepared_with_registry_policy(prepared, cancellation, registry_policy)
    }

    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_prepared_with_registry_policy(
        prepared: PreparedXhttpH2ApplicationRouter,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH2ApplicationRouterBuildError> {
        let registry = XhttpSessionRegistry::spawn_with_application_policy(
            cancellation.clone(),
            registry_policy,
            prepared.application_policy,
        )?;
        Ok(Self {
            packet_backpressure: std::sync::Arc::default(),
            endpoint_cancellation: cancellation,
            connection_cancellation: None,
            application: XhttpPacketApplication::new(prepared.request_plan, registry),
        })
    }

    /// Routes one H2 request after outer host/padding validation.
    ///
    /// `response_headers` contains response state already prepared by that
    /// envelope, such as CORS and response padding. Mandatory packet/reliable
    /// control headers override conflicting entries. A [`Legacy`](
    /// XhttpH2ApplicationRoute::Legacy) result returns the original request,
    /// unread body, responder, and response headers to the caller.
    ///
    /// # Errors
    ///
    /// Returns only H2, registry, or response-construction failures. Ordinary
    /// request errors are written as XHTTP-compatible HTTP statuses and returned
    /// as handled outcomes.
    pub async fn route_validated_h2(
        &self,
        request: Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        self.route_validated_h2_with_legacy_context(
            request,
            respond,
            response_headers,
            XhttpH2LegacyContext::default(),
        )
        .await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep validated H2 request routing, packet-up admission, and legacy compatibility firewall in one function"
    )]
    /// # Errors
    ///
    /// Returns `XhttpH2ApplicationRouterError` if validation, state transition, or transport execution fails.
    pub async fn route_validated_h2_with_legacy_context(
        &self,
        request: Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        legacy_context: XhttpH2LegacyContext,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        let metadata = match self.extract_validated_metadata(&request) {
            Ok(metadata) => metadata,
            Err(status) => return reject_request(respond, &response_headers, status, false),
        };
        if let Some(status) = self
            .application
            .plan()
            .native_role_rejection(request.method(), &metadata)
        {
            return reject_request(respond, &response_headers, status, false);
        }
        if self.application.plan().mode == XhttpMode::PacketUp && metadata.session_id.is_empty() {
            return reject_request(respond, &response_headers, StatusCode::BAD_REQUEST, false);
        }

        let packet_sequence_present = !metadata.sequence.is_empty();
        let is_uplink = request.method() != Method::GET || packet_sequence_present;
        if is_uplink && !metadata.session_id.is_empty() {
            if metadata.sequence.is_empty() {
                if !matches!(
                    self.application.plan().mode,
                    XhttpMode::Auto | XhttpMode::StreamUp
                ) {
                    return reject_request(
                        respond,
                        &response_headers,
                        StatusCode::BAD_REQUEST,
                        false,
                    );
                }
                return Ok(XhttpH2ApplicationRoute::Legacy(XhttpH2LegacyRequest {
                    kind: XhttpH2LegacyKind::StreamUp {
                        session_id: metadata.session_id.into_boxed_str(),
                    },
                    context: legacy_context,
                    request: Box::new(request),
                    respond,
                    response_headers,
                }));
            }

            if !matches!(
                self.application.plan().mode,
                XhttpMode::Auto | XhttpMode::PacketUp
            ) {
                return reject_request(respond, &response_headers, StatusCode::BAD_REQUEST, false);
            }
            return self
                .route_packet_up(request, respond, response_headers, metadata)
                .await;
        }

        let kind = if metadata.session_id.is_empty() {
            XhttpH2LegacyKind::StreamOne
        } else {
            XhttpH2LegacyKind::StreamDown {
                session_id: metadata.session_id.into_boxed_str(),
            }
        };
        Ok(XhttpH2ApplicationRoute::Legacy(XhttpH2LegacyRequest {
            kind,
            context: legacy_context,
            request: Box::new(request),
            respond,
            response_headers,
        }))
    }

    fn extract_validated_metadata(
        &self,
        request: &Request<h2::RecvStream>,
    ) -> Result<ExtractedMetadata, StatusCode> {
        self.application
            .plan()
            .extract_metadata(request.uri(), request.headers())
            .map_err(|error| match error {
                MetadataExtractionError::PathMismatch => StatusCode::NOT_FOUND,
                MetadataExtractionError::Malformed => StatusCode::BAD_REQUEST,
            })
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.application.registry().session_count()
    }

    async fn route_packet_up(
        &self,
        request: Request<h2::RecvStream>,
        mut respond: SendResponse<Bytes>,
        response_headers: HeaderMap,
        metadata: ExtractedMetadata,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        let (parts, body) = request.into_parts();
        let payload = match collect_packet_payload(
            &parts.headers,
            body,
            self.application.plan(),
        )
        .await
        {
            Ok(payload) => payload,
            Err(error) => {
                return reject_request(
                    respond,
                    &response_headers,
                    packet_payload_status(error),
                    false,
                );
            }
        };

        let lifetime = crate::xhttp_h2_packet_backpressure::H2PacketAdmissionLifetime::new(
            self.endpoint_cancellation.clone(),
            self.connection_cancellation.clone(),
        );
        let context = crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext {
            lifetime: &lifetime,
            observation: &self.packet_backpressure,
        };
        let mut application_response = {
            let peer = parts.extensions.get::<XhttpRequestPeer>().and_then(|peer| peer.0);
            drop(parts);
            let admission = async {
                let mut response = self.application
                    .admit_packet_up_h2(metadata, payload, response_headers, context, peer)
                    .await;
                response.finish_on_wire().await;
                response
            };
            tokio::pin!(admission);
            tokio::select! { biased;
                end = lifetime.cancelled() => { lifetime.finish(); self.packet_backpressure.ended(&end); return Err(XhttpH2ApplicationRouterError::PacketAdmissionEnded(end)); }
                reset = std::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                    lifetime.finish();
                    let end = match reset { Ok(reason) => crate::H2PacketRequestEnd::PeerReset(reason), Err(error) => crate::H2PacketRequestEnd::Connection(error) };
                    self.packet_backpressure.ended(&end); return Err(XhttpH2ApplicationRouterError::PacketAdmissionEnded(end));
                }
                result = &mut admission => result,
            }
        };
        let packet_rejection = application_response.take_rejection();
        let (status, response_headers, outcome) = application_response.into_parts();
        let response = packet_response(status, &response_headers);
        if let Err(error) = respond.send_response(response, true) {
            let original = XhttpH2ApplicationRouterError::H2(error);
            return Err(match packet_rejection {
                Some(rejection) => XhttpH2ApplicationRouterError::PacketRejectionResponseFailure {
                    rejection: Box::new(rejection),
                    original: Box::new(original),
                },
                None => original,
            });
        }
        let outcome = packet_route_outcome(outcome, status);
        Ok(XhttpH2ApplicationRoute::Handled(XhttpH2HandledRequest {
            packet_rejection,
            outcome,
        }))
    }
}

async fn collect_packet_payload(
    headers: &HeaderMap,
    body: h2::RecvStream,
    plan: &XhttpApplicationRequestPlan,
) -> Result<Vec<u8>, PacketPayloadError> {
    let mut payload = plan.packet_prefix(headers)?;
    let maximum = plan.max_payload_bytes;
    if packet_payload_uses_body(plan.data_placement) {
        let remaining = maximum
            .checked_sub(payload.len())
            .ok_or(PacketPayloadError::TooLarge)?;
        let body = collect_h2_body(headers, body, remaining).await?;
        append_packet_payload_body(&mut payload, &body, maximum)?;
    }
    Ok(payload)
}

async fn collect_h2_body(
    headers: &HeaderMap,
    mut body: h2::RecvStream,
    maximum: usize,
) -> Result<Vec<u8>, PacketPayloadError> {
    let declared = parse_content_length(headers)?.filter(|length| *length > 0);
    if declared.is_some_and(|length| length > maximum) {
        return Err(PacketPayloadError::TooLarge);
    }
    let mut output = Vec::new();
    output
        .try_reserve(declared.unwrap_or_default().min(maximum))
        .map_err(|_| PacketPayloadError::AllocationFailed)?;
    while let Some(next) = body.data().await {
        let bytes = next.map_err(|_| PacketPayloadError::Malformed)?;
        let length = bytes.len();
        body.flow_control()
            .release_capacity(length)
            .map_err(|_| PacketPayloadError::Malformed)?;
        let next_length = output
            .len()
            .checked_add(length)
            .ok_or(PacketPayloadError::TooLarge)?;
        if next_length > maximum {
            return Err(PacketPayloadError::TooLarge);
        }
        output
            .try_reserve(length)
            .map_err(|_| PacketPayloadError::AllocationFailed)?;
        output.extend_from_slice(&bytes);
    }
    if declared.is_some_and(|length| length != output.len()) {
        return Err(PacketPayloadError::Malformed);
    }
    Ok(output)
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<usize>, PacketPayloadError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => std::str::from_utf8(trim_ascii_space(value.as_bytes()))
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or(PacketPayloadError::Malformed),
        (Some(_), Some(_)) => Err(PacketPayloadError::Malformed),
    }
}

impl fmt::Debug for XhttpH2ApplicationRouter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2ApplicationRouter")
            .field("plan", self.application.plan())
            .field("session_count", &self.session_count())
            .finish_non_exhaustive()
    }
}

/// Result of routing one validated H2 request.
pub enum XhttpH2ApplicationRoute {
    /// Request is outside the packet-up/reliable vocabulary and remains intact.
    Legacy(XhttpH2LegacyRequest),
    /// Request was answered by this router.
    Handled(XhttpH2HandledRequest),
}

impl XhttpH2ApplicationRoute {
    #[must_use]
    pub fn into_legacy(self) -> Option<XhttpH2LegacyRequest> {
        match self {
            Self::Legacy(request) => Some(request),
            Self::Handled(_) => None,
        }
    }

    #[must_use]
    pub fn into_handled(self) -> Option<XhttpH2HandledRequest> {
        match self {
            Self::Legacy(_) => None,
            Self::Handled(request) => Some(request),
        }
    }
}

impl fmt::Debug for XhttpH2ApplicationRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy(_) => formatter.write_str("XhttpH2ApplicationRoute::Legacy(..)"),
            Self::Handled(request) => formatter
                .debug_tuple("XhttpH2ApplicationRoute::Handled")
                .field(request)
                .finish(),
        }
    }
}

/// Official raw XHTTP request shape returned by the compatibility firewall.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XhttpH2LegacyKind {
    /// One request body and response form one full-duplex logical connection.
    StreamOne,
    /// A request body supplies the upload half of a named logical connection.
    StreamUp { session_id: Box<str> },
    /// A response body supplies the download half of a named logical connection.
    StreamDown { session_id: Box<str> },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XhttpH2LegacyContext {
    stream_up_padding_eligible: bool,
}

impl XhttpH2LegacyContext {
    #[must_use]
    pub const fn new(stream_up_padding_eligible: bool) -> Self {
        Self {
            stream_up_padding_eligible,
        }
    }

    #[must_use]
    pub const fn stream_up_padding_eligible(self) -> bool {
        self.stream_up_padding_eligible
    }
}

/// Original request state returned by the compatibility firewall.
pub struct XhttpH2LegacyRequest {
    kind: XhttpH2LegacyKind,
    context: XhttpH2LegacyContext,
    request: Box<Request<h2::RecvStream>>,
    respond: SendResponse<Bytes>,
    response_headers: HeaderMap,
}

impl XhttpH2LegacyRequest {
    #[must_use]
    pub const fn kind(&self) -> &XhttpH2LegacyKind {
        &self.kind
    }

    #[must_use]
    pub const fn context(&self) -> XhttpH2LegacyContext {
        self.context
    }

    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        XhttpH2LegacyKind,
        Request<h2::RecvStream>,
        SendResponse<Bytes>,
        HeaderMap,
    ) {
        (
            self.kind,
            *self.request,
            self.respond,
            self.response_headers,
        )
    }
}

impl fmt::Debug for XhttpH2LegacyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2LegacyRequest")
            .field("kind", &self.kind)
            .field("method", self.request.method())
            .field("uri", self.request.uri())
            .field("response_headers", &self.response_headers)
            .finish_non_exhaustive()
    }
}

/// Completed request outcome handled directly by the router.
pub struct XhttpH2HandledRequest {
    packet_rejection: Option<crate::PacketAdmissionRejection>,
    outcome: XhttpH2RequestOutcome,
}

impl XhttpH2HandledRequest {
    pub fn take_packet_rejection(&mut self) -> Option<crate::PacketAdmissionRejection> {
        self.packet_rejection.take()
    }
    #[must_use]
    pub const fn outcome(&self) -> XhttpH2RequestOutcome {
        self.outcome
    }
}

impl fmt::Debug for XhttpH2HandledRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2HandledRequest")
            .field("outcome", &self.outcome)
            .field("packet_rejection", &self.packet_rejection.is_some())
            .finish()
    }
}

/// Observable request-level result without exposing transport internals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2RequestOutcome {
    PacketUp(PacketUpAccept),
    /// Browser CORS preflight answered by the outer request envelope.
    Preflight,
    Rejected(StatusCode),
}

#[derive(Debug)]
pub enum XhttpH2ApplicationRouterBuildError {
    InvalidMetadataHeader(&'static str),
    InvalidUplinkMethod,
    InvalidUplinkDataHeader,
    InvalidPacketPayloadLimit(i32),
    InvalidBufferedPacketLimit(i64),
    PacketLimits(PacketLimitsError),
    ApplicationPolicy(crate::XhttpH2ApplicationPolicyError),
    Registry(XhttpSessionRegistryError),
}

impl fmt::Display for XhttpH2ApplicationRouterBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadataHeader(field) => {
                write!(formatter, "XHTTP {field} header name is invalid")
            }
            Self::InvalidUplinkMethod => formatter.write_str("invalid XHTTP uplink method"),
            Self::InvalidUplinkDataHeader => {
                formatter.write_str("XHTTP uplink data header prefix is invalid")
            }
            Self::InvalidPacketPayloadLimit(limit) => {
                write!(formatter, "XHTTP packet payload limit {limit} is invalid")
            }
            Self::InvalidBufferedPacketLimit(limit) => {
                write!(formatter, "XHTTP buffered packet limit {limit} is invalid")
            }
            Self::PacketLimits(error) => write!(formatter, "invalid packet limits: {error}"),
            Self::ApplicationPolicy(error) => {
                write!(formatter, "invalid XHTTP application policy: {error}")
            }
            Self::Registry(error) => write!(formatter, "failed to create XHTTP registry: {error}"),
        }
    }
}

impl Error for XhttpH2ApplicationRouterBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PacketLimits(error) => Some(error),
            Self::ApplicationPolicy(error) => Some(error),
            Self::Registry(error) => Some(error),
            Self::InvalidMetadataHeader(_)
            | Self::InvalidUplinkMethod
            | Self::InvalidUplinkDataHeader
            | Self::InvalidPacketPayloadLimit(_)
            | Self::InvalidBufferedPacketLimit(_) => None,
        }
    }
}

impl From<PacketLimitsError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: PacketLimitsError) -> Self {
        Self::PacketLimits(error)
    }
}

impl From<XhttpApplicationRequestPlanError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: XhttpApplicationRequestPlanError) -> Self {
        match error {
            XhttpApplicationRequestPlanError::InvalidMetadataHeader(field) => {
                Self::InvalidMetadataHeader(field)
            }
            XhttpApplicationRequestPlanError::InvalidUplinkMethod => Self::InvalidUplinkMethod,
            XhttpApplicationRequestPlanError::InvalidUplinkDataHeader => {
                Self::InvalidUplinkDataHeader
            }
            XhttpApplicationRequestPlanError::InvalidPacketPayloadLimit(limit) => {
                Self::InvalidPacketPayloadLimit(limit)
            }
            XhttpApplicationRequestPlanError::InvalidBufferedPacketLimit(limit) => {
                Self::InvalidBufferedPacketLimit(limit)
            }
            XhttpApplicationRequestPlanError::PacketLimits(error) => Self::PacketLimits(error),
        }
    }
}

impl From<crate::XhttpH2ApplicationPolicyError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: crate::XhttpH2ApplicationPolicyError) -> Self {
        Self::ApplicationPolicy(error)
    }
}

impl From<XhttpSessionRegistryError> for XhttpH2ApplicationRouterBuildError {
    fn from(error: XhttpSessionRegistryError) -> Self {
        Self::Registry(error)
    }
}

fn packet_response(status: StatusCode, response_headers: &HeaderMap) -> http::Response<()> {
    let mut response = http::Response::new(());
    *response.status_mut() = status;
    response.headers_mut().clone_from(response_headers);
    response
}

pub(crate) fn send_empty_response_with_headers(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    no_store: bool,
    response_headers: &HeaderMap,
) -> Result<(), h2::Error> {
    let mut response = http::Response::new(());
    *response.status_mut() = status;
    response.headers_mut().clone_from(response_headers);
    if no_store {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    respond.send_response(response, true).map(drop)
}

fn packet_route_outcome(
    outcome: XhttpPacketApplicationOutcome,
    status: StatusCode,
) -> XhttpH2RequestOutcome {
    match outcome {
        XhttpPacketApplicationOutcome::Admitted(admission) => {
            XhttpH2RequestOutcome::PacketUp(admission)
        }
        XhttpPacketApplicationOutcome::Rejected => XhttpH2RequestOutcome::Rejected(status),
    }
}

fn packet_payload_status(error: PacketPayloadError) -> StatusCode {
    match error {
        PacketPayloadError::Malformed => StatusCode::BAD_REQUEST,
        PacketPayloadError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        PacketPayloadError::AllocationFailed => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[derive(Debug)]
pub enum XhttpH2ApplicationRouterError {
    PacketAdmissionEnded(crate::H2PacketRequestEnd),
    PacketRejectionResponseFailure {
        rejection: Box<crate::PacketAdmissionRejection>,
        original: Box<Self>,
    },
    Registry(XhttpSessionRegistryError),
    H2(h2::Error),
    InvariantViolation,
}

impl XhttpH2ApplicationRouterError {
    pub fn packet_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        match self {
            Self::PacketRejectionResponseFailure { rejection, .. } => Some(rejection),
            _ => None,
        }
    }
}

impl fmt::Display for XhttpH2ApplicationRouterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketRejectionResponseFailure { original, .. } => {
                fmt::Display::fmt(original, formatter)
            }
            Self::PacketAdmissionEnded(end) => std::fmt::Display::fmt(end, formatter),
            Self::Registry(error) => write!(formatter, "XHTTP registry failure: {error}"),
            Self::H2(error) => write!(formatter, "XHTTP H2 response failure: {error}"),
            Self::InvariantViolation => {
                formatter.write_str("XHTTP request router invariant was violated")
            }
        }
    }
}

impl Error for XhttpH2ApplicationRouterError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PacketAdmissionEnded(end) => Some(end),
            Self::PacketRejectionResponseFailure { original, .. } => Some(original.as_ref()),
            Self::Registry(error) => Some(error),
            Self::H2(error) => Some(error),
            Self::InvariantViolation => None,
        }
    }
}

impl From<XhttpSessionRegistryError> for XhttpH2ApplicationRouterError {
    fn from(error: XhttpSessionRegistryError) -> Self {
        Self::Registry(error)
    }
}

impl From<h2::Error> for XhttpH2ApplicationRouterError {
    fn from(error: h2::Error) -> Self {
        Self::H2(error)
    }
}

fn reject_request(
    respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    status: StatusCode,
    no_store: bool,
) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
    complete_empty_request(
        respond,
        response_headers,
        status,
        no_store,
        XhttpH2RequestOutcome::Rejected(status),
    )
}

/// # Errors
///
/// Returns `XhttpH2ApplicationRouterError` if validation, state transition, or transport execution fails.
pub fn complete_empty_request(
    mut respond: SendResponse<Bytes>,
    response_headers: &HeaderMap,
    status: StatusCode,
    no_store: bool,
    outcome: XhttpH2RequestOutcome,
) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
    send_empty_response_with_headers(&mut respond, status, no_store, response_headers)?;
    Ok(XhttpH2ApplicationRoute::Handled(XhttpH2HandledRequest {
        packet_rejection: None,
        outcome,
    }))
}

#[cfg(test)]
mod tests;
