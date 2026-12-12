// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use aws_lc_rs::constant_time;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use h2::server::SendResponse;
use http::header::{CACHE_CONTROL, COOKIE, HOST, ORIGIN, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use weneed_config_adapter::{
    MetadataPlacement, PaddingMethod, PaddingPlacement, UplinkDataPlacement, XhttpPlan,
    XhttpRequestHeaders,
};
use weneed_reality_server_flight::CancellationToken;

use crate::xhttp_application_request::{
    MetadataExtractionError, ParsedCookies, XhttpRequestPeer, normalize_path, percent_decode, query_first_bytes,
};
use crate::xhttp_h2_application_router::{
    PreparedXhttpH2ApplicationRouter, XhttpH2ApplicationRoute, XhttpH2ApplicationRouter,
    XhttpH2ApplicationRouterBuildError, XhttpH2ApplicationRouterError, XhttpH2LegacyContext,
    XhttpH2RequestOutcome, complete_empty_request,
};

const DEFAULT_PADDING_FROM: i32 = 100;
const DEFAULT_PADDING_TO: i32 = 1_000;
const TOKENISH_VALIDATION_TOLERANCE: usize = 2;
const TOKENISH_MAX_ADJUSTMENTS: usize = 150;
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const ACCESS_CONTROL_ALLOW_ORIGIN: HeaderName =
    HeaderName::from_static("access-control-allow-origin");
const ACCESS_CONTROL_ALLOW_CREDENTIALS: HeaderName =
    HeaderName::from_static("access-control-allow-credentials");
const ACCESS_CONTROL_ALLOW_METHODS: HeaderName =
    HeaderName::from_static("access-control-allow-methods");
const ACCESS_CONTROL_ALLOW_HEADERS: HeaderName =
    HeaderName::from_static("access-control-allow-headers");
const ACCESS_CONTROL_REQUEST_METHOD: HeaderName =
    HeaderName::from_static("access-control-request-method");
const ACCESS_CONTROL_REQUEST_HEADERS: HeaderName =
    HeaderName::from_static("access-control-request-headers");
const REFERER: HeaderName = HeaderName::from_static("referer");
const DEFAULT_RESPONSE_PADDING_HEADER: HeaderName = HeaderName::from_static("x-padding");

/// Request-level public H2 envelope around the R7C application router.
///
/// This value intentionally does not bind a socket or execute the official raw
/// Legacy stream. It owns the outer XHTTP handler order: host, path, CORS,
/// response padding, OPTIONS, request-padding validation, then application
/// routing. A Legacy result still contains the original unread request body and
/// responder for the later stream/VLESS owner.
#[derive(Clone)]
pub struct XhttpH2RequestEnvelope {
    plan: XhttpH2EnvelopePlan,
    router: XhttpH2ApplicationRouter,
    entropy: Arc<dyn XhttpPaddingEntropy>,
    peer: Option<XhttpRequestPeer>,
    conn_endpoint: Option<crate::proxy_protocol::InboundEndpointContext>,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    unix_error_log: Option<(Arc<crate::log_runtime::LogRuntime>, Box<str>)>,
}

struct PreparedXhttpH2RequestEnvelope {
    plan: XhttpH2EnvelopePlan,
    router: PreparedXhttpH2ApplicationRouter,
}

pub enum RequestHead {
    Valid {
        headers: HeaderMap,
        stream_up_padding_eligible: bool,
    },
    Empty {
        headers: HeaderMap,
        status: StatusCode,
    },
}

impl XhttpH2RequestEnvelope {
    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
        unix_error_log: Option<(Arc<crate::log_runtime::LogRuntime>, Box<str>)>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self.unix_error_log = unix_error_log;
        self
    }

    #[must_use]
    pub fn with_packet_connection_cancellation(
        &self,
        token: Option<weneed_reality_server_flight::CancellationToken>,
        peer: Option<SocketAddr>,
    ) -> Self {
        let mut clone = self.clone();
        clone.router = self.router.with_packet_connection_cancellation(token);
        clone.peer = Some(XhttpRequestPeer(peer));
        clone.conn_endpoint = None;
        clone
    }

    #[must_use]
    pub fn with_packet_connection_endpoint(
        &self,
        token: Option<weneed_reality_server_flight::CancellationToken>,
        endpoint: Option<crate::proxy_protocol::InboundEndpointContext>,
    ) -> Self {
        let mut clone = self.clone();
        clone.router = self.router.with_packet_connection_cancellation(token);
        clone.peer = endpoint
            .as_ref()
            .map(|ep| XhttpRequestPeer(ep.verified_client()));
        clone.conn_endpoint = endpoint;
        clone
    }

    pub fn resolve_request_peer(
        &self,
        conn_endpoint: Option<&crate::proxy_protocol::InboundEndpointContext>,
        fallback_peer: Option<SocketAddr>,
        headers: &HeaderMap,
    ) -> Option<SocketAddr> {
        let log_ref = self
            .unix_error_log
            .as_ref()
            .map(|(log, tag)| (log.as_ref(), tag.as_ref()));
        if let Some(ep) = conn_endpoint {
            ep.with_resolved_header_map_xff(self.trusted_proxies.as_deref(), headers, log_ref)
                .verified_client()
        } else if let Some(addr) = fallback_peer {
            let local = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
            crate::proxy_protocol::InboundEndpointContext::direct_tcp(local, addr)
                .with_resolved_header_map_xff(self.trusted_proxies.as_deref(), headers, log_ref)
                .verified_client()
        } else {
            None
        }
    }
    pub fn packet_backpressure_observer(
        &self,
    ) -> Arc<crate::xhttp_h2_packet_backpressure::H2PacketBackpressureObserver> {
        self.router.packet_backpressure_observer()
    }

    pub fn application_registry(&self) -> crate::XhttpSessionRegistry {
        self.router.application_registry()
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn packet_application(
        &self,
    ) -> crate::xhttp_packet_application::XhttpPacketApplication {
        self.router.application_clone()
    }

    /// Builds one request envelope and its bounded application router.
    ///
    /// # Errors
    ///
    /// Rejects an invalid configured padding header/cookie representation or a
    /// failure to construct the underlying application router.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH2RequestEnvelopeBuildError> {
        Self::spawn_inner(
            plan,
            cancellation,
            Arc::new(SystemXhttpPaddingEntropy::new()),
        )
    }

    fn spawn_inner(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        entropy: Arc<dyn XhttpPaddingEntropy>,
    ) -> Result<Self, XhttpH2RequestEnvelopeBuildError> {
        let prepared = Self::prepare_config(plan)?;
        let router = XhttpH2ApplicationRouter::spawn_prepared(prepared.router, cancellation)?;
        Ok(Self {
            plan: prepared.plan,
            router,
            entropy,
            peer: None,
            conn_endpoint: None,
            trusted_proxies: None,
            unix_error_log: None,
        })
    }

    #[cfg(feature = "transport-xhttp")]
    /// # Errors
    ///
    /// Returns `XhttpH2RequestEnvelopeBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_listener(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        registry_policy: crate::XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH2RequestEnvelopeBuildError> {
        let prepared = Self::prepare_config(plan)?;
        let router = XhttpH2ApplicationRouter::spawn_prepared_with_registry_policy(
            prepared.router,
            cancellation,
            registry_policy,
        )?;
        Ok(Self {
            plan: prepared.plan,
            router,
            entropy: Arc::new(SystemXhttpPaddingEntropy::new()),
            peer: None,
            conn_endpoint: None,
            trusted_proxies: None,
            unix_error_log: None,
        })
    }

    /// # Errors
    ///
    /// Returns `XhttpH2RequestEnvelopeBuildError` if validation, state transition, or transport execution fails.
    pub fn validate_config(
        plan: &XhttpPlan,
    ) -> Result<(), XhttpH2RequestEnvelopeBuildError> {
        Self::prepare_config(plan).map(drop)
    }

    fn prepare_config(
        plan: &XhttpPlan,
    ) -> Result<PreparedXhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError> {
        Ok(PreparedXhttpH2RequestEnvelope {
            plan: XhttpH2EnvelopePlan::from_xhttp(plan)?,
            router: XhttpH2ApplicationRouter::prepare_config(plan)?,
        })
    }

    #[cfg(test)]
    fn spawn_with_entropy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        entropy: Arc<dyn XhttpPaddingEntropy>,
    ) -> Result<Self, XhttpH2RequestEnvelopeBuildError> {
        Self::spawn_inner(plan, cancellation, entropy)
    }

    /// Routes one accepted H2 request through the XHTTP outer handler order.
    ///
    /// Ordinary host/path/padding failures and OPTIONS are answered here. Only
    /// H2 response failures or application-registry failures are returned as
    /// runtime errors.
    ///
    /// # Errors
    ///
    /// Returns an application-router/H2 response failure.
    pub async fn route_h2(
        &self,
        mut request: Request<h2::RecvStream>,
        respond: SendResponse<Bytes>,
    ) -> Result<XhttpH2ApplicationRoute, XhttpH2ApplicationRouterError> {
        match self.validate_head(&request) {
            RequestHead::Empty { headers, status } => complete_empty_request(
                respond,
                &headers,
                status,
                false,
                if status == StatusCode::OK {
                    XhttpH2RequestOutcome::Preflight
                } else {
                    XhttpH2RequestOutcome::Rejected(status)
                },
            ),
            RequestHead::Valid {
                headers,
                stream_up_padding_eligible,
            } => {
                if self.conn_endpoint.is_some() || self.peer.is_some() {
                    let resolved = self.resolve_request_peer(
                        self.conn_endpoint.as_ref(),
                        self.peer.and_then(|peer| peer.0),
                        request.headers(),
                    );
                    request.extensions_mut().insert(XhttpRequestPeer(resolved));
                }
                self.router
                    .route_validated_h2_with_legacy_context(
                        request,
                        respond,
                        headers,
                        XhttpH2LegacyContext::new(stream_up_padding_eligible),
                    )
                    .await
            }
        }
    }

    pub fn validate_head<T>(&self, request: &Request<T>) -> RequestHead {
        self.validate_head_with_request_line(request, None)
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn h1_response_header_name<'a>(&'a self, name: &'a HeaderName) -> &'a str {
        self.plan.response_header_names.get(name.as_str()).map_or(name.as_str(), String::as_str)
    }

    pub fn validate_head_with_request_line<T>(
        &self,
        request: &Request<T>,
        request_line_bytes: Option<usize>,
    ) -> RequestHead {
        let reject = |status| RequestHead::Empty {
            headers: HeaderMap::new(),
            status,
        };
        if let Some(limit) = self.plan.application_header_limit
            && !request_head_within_limit(request, limit, request_line_bytes)
        {
            return reject(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        if !self.plan.valid_host(request) {
            return reject(StatusCode::NOT_FOUND);
        }

        let decoded_path = match percent_decode(request.uri().path().as_bytes()) {
            Ok(path) => path,
            Err(MetadataExtractionError::Malformed | MetadataExtractionError::PathMismatch) => {
                return reject(StatusCode::BAD_REQUEST);
            }
        };
        if !decoded_path.starts_with(&self.plan.normalized_path) {
            return reject(StatusCode::NOT_FOUND);
        }

        let mut response_headers = self.plan.cors_headers(request.method(), request.headers());
        if self
            .plan
            .apply_response_padding(&mut response_headers, self.entropy.as_ref())
            .is_err()
        {
            return RequestHead::Empty {
                headers: response_headers,
                status: StatusCode::INTERNAL_SERVER_ERROR,
            };
        }

        if request.method() == Method::OPTIONS
            && (self.plan.application_header_limit.is_none()
                || request
                    .headers()
                    .get(ACCESS_CONTROL_REQUEST_METHOD)
                    .is_some_and(|method| !method.is_empty()))
        {
            return RequestHead::Empty {
                headers: response_headers,
                status: StatusCode::OK,
            };
        }

        if let Err(status) = verify_request_headers(&self.plan.request_headers, request.headers()) {
            return reject(status);
        }

        let padding = self.plan.extract_request_padding(request);
        if !self.plan.valid_request_padding(padding.as_ref()) {
            return RequestHead::Empty {
                headers: response_headers,
                status: StatusCode::BAD_REQUEST,
            };
        }

        let stream_up_padding_eligible = request
            .headers()
            .get(REFERER)
            .is_some_and(|value| !value.is_empty())
            || self.plan.obfs_padding_accepted(padding.as_ref());

        for (name, value) in &self.plan.response_headers {
            response_headers.append(name.clone(), value.clone());
        }
        if self.plan.application_header_limit.is_some() {
            response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        RequestHead::Valid {
            headers: response_headers,
            stream_up_padding_eligible,
        }
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.router.session_count()
    }
}

pub fn request_head_within_limit<T>(
    request: &Request<T>,
    limit: usize,
    request_line_bytes: Option<usize>,
) -> bool {
    let multiplexed = request_line_bytes.is_none();
    let authority = request.uri().authority().filter(|_| multiplexed);
    let mut bytes = request_line_bytes.unwrap_or_default();
    if let Some(authority) = authority {
        bytes = bytes.saturating_add(HOST.as_str().len() + authority.as_str().len() + 4);
    }
    let mut cookie_seen = false;
    for (name, value) in request.headers() {
        if authority.is_some() && name == HOST {
            continue;
        }
        let overhead = if multiplexed && name == COOKIE {
            let overhead = if cookie_seen {
                2
            } else {
                name.as_str().len() + 4
            };
            cookie_seen = true;
            overhead
        } else {
            name.as_str().len() + 4
        };
        bytes = bytes
            .saturating_add(overhead)
            .saturating_add(value.as_bytes().len());
        if bytes > limit {
            return false;
        }
    }
    bytes <= limit
}

impl fmt::Debug for XhttpH2RequestEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpH2RequestEnvelope")
            .field("plan", &self.plan)
            .field("session_count", &self.session_count())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum XhttpH2RequestEnvelopeBuildError {
    InvalidPaddingHeader,
    InvalidPaddingCookie,
    InvalidPaddingHeaderValue,
    Router(XhttpH2ApplicationRouterBuildError),
}

impl fmt::Display for XhttpH2RequestEnvelopeBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPaddingHeader => {
                formatter.write_str("XHTTP padding header name is invalid")
            }
            Self::InvalidPaddingCookie => {
                formatter.write_str("XHTTP response padding cookie name is invalid")
            }
            Self::InvalidPaddingHeaderValue => {
                formatter.write_str("XHTTP query-in-header padding prefix is invalid")
            }
            Self::Router(error) => write!(formatter, "failed to build XHTTP router: {error}"),
        }
    }
}

impl Error for XhttpH2RequestEnvelopeBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Router(error) => Some(error),
            Self::InvalidPaddingHeader
            | Self::InvalidPaddingCookie
            | Self::InvalidPaddingHeaderValue => None,
        }
    }
}

impl From<XhttpH2ApplicationRouterBuildError> for XhttpH2RequestEnvelopeBuildError {
    fn from(error: XhttpH2ApplicationRouterBuildError) -> Self {
        Self::Router(error)
    }
}

#[derive(Clone, Debug)]
struct XhttpH2EnvelopePlan {
    hosts: Vec<String>,
    normalized_path: Vec<u8>,
    cors_credentials: bool,
    application_header_limit: Option<usize>,
    request_headers: XhttpRequestHeaders,
    response_headers: HeaderMap,
    #[cfg(feature = "transport-xhttp")]
    response_header_names: std::collections::BTreeMap<String, String>,
    padding: PaddingPolicy,
}

impl XhttpH2EnvelopePlan {
    fn from_xhttp(plan: &XhttpPlan) -> Result<Self, XhttpH2RequestEnvelopeBuildError> {
        let configured = plan.padding();
        let range = if configured.bytes().from() == 0 && configured.bytes().to() == 0 {
            PaddingRange {
                from: DEFAULT_PADDING_FROM,
                to: DEFAULT_PADDING_TO,
            }
        } else {
            PaddingRange {
                from: configured.bytes().from(),
                to: configured.bytes().to(),
            }
        };

        let configured_header = HeaderName::from_bytes(configured.header().as_bytes()).ok();
        let response = if configured.obfs_mode() {
            let header = match configured.placement() {
                PaddingPlacement::Header | PaddingPlacement::QueryInHeader => Some(
                    configured_header
                        .clone()
                        .ok_or(XhttpH2RequestEnvelopeBuildError::InvalidPaddingHeader)?,
                ),
                PaddingPlacement::Cookie | PaddingPlacement::Query => None,
            };
            if configured.placement() == PaddingPlacement::Cookie
                && !valid_cookie_name(configured.key().as_bytes())
            {
                return Err(XhttpH2RequestEnvelopeBuildError::InvalidPaddingCookie);
            }
            if configured.placement() == PaddingPlacement::QueryInHeader {
                let prefix = format!("?{}=", configured.key());
                HeaderValue::from_str(&prefix)
                    .map_err(|_| XhttpH2RequestEnvelopeBuildError::InvalidPaddingHeaderValue)?;
            }
            ResponsePaddingPolicy {
                placement: configured.placement(),
                key: configured.key().to_owned(),
                header,
                method: configured.method(),
            }
        } else {
            ResponsePaddingPolicy {
                placement: PaddingPlacement::Header,
                key: "x_padding".to_owned(),
                header: Some(DEFAULT_RESPONSE_PADDING_HEADER),
                method: PaddingMethod::RepeatX,
            }
        };

        let mut response_headers = HeaderMap::new();
        for (name, values) in plan.response_headers().fields() {
            let header = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| XhttpH2RequestEnvelopeBuildError::InvalidPaddingHeader)?;
            for value in values {
                let value = HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| XhttpH2RequestEnvelopeBuildError::InvalidPaddingHeaderValue)?;
                response_headers.append(header.clone(), value);
            }
        }
        let hosts = if !plan.inbound_hosts().is_empty() {
            plan.inbound_hosts().to_vec()
        } else if !plan.host().is_empty() {
            vec![plan.host().to_owned()]
        } else {
            Vec::new()
        };
        Ok(Self {
            hosts,
            normalized_path: normalize_path(plan.path()).into_bytes(),
            application_header_limit: plan
                .native_header_limits()
                .map(|limits| usize::try_from(limits.application).unwrap_or(usize::MAX)),
            request_headers: plan.request_headers().clone(),
            response_headers,
            #[cfg(feature = "transport-xhttp")]
            response_header_names: plan.response_headers().fields().keys()
                .map(|name| (name.to_ascii_lowercase(), name.clone()))
                .collect(),
            cors_credentials: plan.metadata().session().placement() == MetadataPlacement::Cookie
                || plan.metadata().sequence().placement() == MetadataPlacement::Cookie
                || configured.placement() == PaddingPlacement::Cookie
                || plan.uplink().data_placement() == UplinkDataPlacement::Cookie
                || !plan.request_headers().cookie_groups().is_empty(),
            padding: PaddingPolicy {
                range,
                obfs_mode: configured.obfs_mode(),
                key: configured.key().as_bytes().to_vec(),
                configured_header,
                configured_placement: configured.placement(),
                method: configured.method(),
                response,
            },
        })
    }

    fn valid_host<T>(&self, request: &Request<T>) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        request_host(request)
            .is_some_and(|request| self.hosts.iter().any(|configured| host_matches(request, configured)))
    }

    fn cors_headers(&self, method: &Method, request_headers: &HeaderMap) -> HeaderMap {
        let mut response = HeaderMap::new();
        if let Some(origin) = request_headers.get(ORIGIN) {
            response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        } else {
            response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        }
        if self.cors_credentials {
            response.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if method == Method::OPTIONS {
            response.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                request_headers
                    .get(ACCESS_CONTROL_REQUEST_METHOD)
                    .cloned()
                    .unwrap_or_else(|| HeaderValue::from_static("*")),
            );
            response.insert(
                ACCESS_CONTROL_ALLOW_HEADERS,
                request_headers
                    .get(ACCESS_CONTROL_REQUEST_HEADERS)
                    .cloned()
                    .unwrap_or_else(|| HeaderValue::from_static("*")),
            );
        }
        response
    }

    fn apply_response_padding(
        &self,
        headers: &mut HeaderMap,
        entropy: &dyn XhttpPaddingEntropy,
    ) -> Result<(), PaddingGenerationError> {
        let length = self.padding.range.sample(entropy)?;
        let value = generate_padding(self.padding.response.method, length, entropy)?;
        match self.padding.response.placement {
            PaddingPlacement::Header => {
                let header = self
                    .padding
                    .response
                    .header
                    .as_ref()
                    .ok_or(PaddingGenerationError::InvalidHeaderValue)?;
                headers.insert(header, padding_header_value(&value)?);
            }
            PaddingPlacement::QueryInHeader => {
                let header = self
                    .padding
                    .response
                    .header
                    .as_ref()
                    .ok_or(PaddingGenerationError::InvalidHeaderValue)?;
                let mut encoded = String::new();
                encoded
                    .try_reserve(
                        self.padding
                            .response
                            .key
                            .len()
                            .saturating_add(value.len())
                            .saturating_add(2),
                    )
                    .map_err(|_| PaddingGenerationError::AllocationFailed)?;
                encoded.push('?');
                encoded.push_str(&self.padding.response.key);
                encoded.push('=');
                encoded.push_str(&value);
                headers.insert(header, padding_header_value(&encoded)?);
            }
            PaddingPlacement::Cookie => {
                let mut cookie = String::new();
                cookie
                    .try_reserve(
                        self.padding
                            .response
                            .key
                            .len()
                            .saturating_add(value.len())
                            .saturating_add(9),
                    )
                    .map_err(|_| PaddingGenerationError::AllocationFailed)?;
                cookie.push_str(&self.padding.response.key);
                cookie.push('=');
                cookie.push_str(&value);
                cookie.push_str("; Path=/");
                headers.append(SET_COOKIE, padding_header_value(&cookie)?);
            }
            PaddingPlacement::Query => {}
        }
        Ok(())
    }

    fn extract_request_padding<'request, T>(
        &self,
        request: &'request Request<T>,
    ) -> Cow<'request, [u8]> {
        self.padding.extract_request(request)
    }

    fn valid_request_padding(&self, value: &[u8]) -> bool {
        self.padding.valid(value)
    }

    fn obfs_padding_accepted(&self, value: &[u8]) -> bool {
        self.padding.obfs_mode && !value.is_empty()
    }
}

fn verify_request_headers(
    required: &XhttpRequestHeaders,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let equivalent = |expected: &str, received: &[u8]| {
        constant_time::verify_slices_are_equal(expected.as_bytes(), received).is_ok()
    };
    let mut authorized = true;
    for (name, alternatives) in required.fields() {
        let mut matches = false;
        for received in headers.get_all(name.as_str()) {
            for expected in alternatives {
                matches |= equivalent(expected, received.as_bytes());
            }
        }
        authorized &= matches;
    }
    if !required.cookie_groups().is_empty() {
        let cookies = ParsedCookies::from_headers(headers);
        let mut matches_any_group = false;
        for group in required.cookie_groups() {
            let mut matches_group = true;
            for (name, expected) in group {
                let mut values = cookies.occurrences(name);
                let received = values.next();
                if received == Some(None) || values.next().is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                matches_group &= received.flatten().is_some_and(|value| equivalent(expected, value));
            }
            matches_any_group |= matches_group;
        }
        authorized &= matches_any_group;
    }
    authorized.then_some(()).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Clone, Copy, Debug)]
struct PaddingRange {
    from: i32,
    to: i32,
}

impl PaddingRange {
    fn sample(self, entropy: &dyn XhttpPaddingEntropy) -> Result<usize, PaddingGenerationError> {
        if self.from == self.to {
            return usize::try_from(self.from).map_err(|_| PaddingGenerationError::InvalidRange);
        }
        let width = u32::try_from(i64::from(self.to) - i64::from(self.from))
            .map_err(|_| PaddingGenerationError::InvalidRange)?;
        let sampled = sample_below(entropy, width)?;
        usize::try_from(i64::from(self.from) + i64::from(sampled))
            .map_err(|_| PaddingGenerationError::InvalidRange)
    }
}

#[derive(Clone, Debug)]
struct PaddingPolicy {
    range: PaddingRange,
    obfs_mode: bool,
    key: Vec<u8>,
    configured_header: Option<HeaderName>,
    configured_placement: PaddingPlacement,
    method: PaddingMethod,
    response: ResponsePaddingPolicy,
}

impl PaddingPolicy {
    fn extract_request<'request, T>(&self, request: &'request Request<T>) -> Cow<'request, [u8]> {
        if !self.obfs_mode {
            if let Some(referer) = request
                .headers()
                .get(REFERER)
                .filter(|value| !value.is_empty())
            {
                return urlish_query(referer.as_bytes()).map_or_else(
                    || Cow::Borrowed(&[] as &[u8]),
                    |query| query_value(query, b"x_padding"),
                );
            }
            return query_value(
                request.uri().query().unwrap_or_default().as_bytes(),
                b"x_padding",
            );
        }

        let cookies = ParsedCookies::from_headers(request.headers());
        if let Some(value) = std::str::from_utf8(&self.key)
            .ok()
            .and_then(|key| cookies.first(key))
            && !value.is_empty()
        {
            return Cow::Owned(value.to_vec());
        }

        if let Some(header) = self.configured_header.as_ref()
            && let Some(value) = request.headers().get(header)
            && !value.is_empty()
        {
            if self.configured_placement == PaddingPlacement::Header {
                return Cow::Borrowed(value.as_bytes());
            }
            if let Some(query) = urlish_query(value.as_bytes()) {
                return query_value(query, &self.key);
            }
        }

        query_value(
            request.uri().query().unwrap_or_default().as_bytes(),
            &self.key,
        )
    }

    fn valid(&self, value: &[u8]) -> bool {
        if value.is_empty() {
            return false;
        }
        let from = usize::try_from(self.range.from).unwrap_or(usize::MAX);
        let to = usize::try_from(self.range.to).unwrap_or_default();
        match self.method {
            PaddingMethod::RepeatX => value.len() >= from && value.len() <= to,
            PaddingMethod::Tokenish => {
                let Some(length) = hpack_huffman_encoded_len(value) else {
                    return false;
                };
                length >= from.saturating_sub(TOKENISH_VALIDATION_TOLERANCE)
                    && length <= to.saturating_add(TOKENISH_VALIDATION_TOLERANCE)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ResponsePaddingPolicy {
    placement: PaddingPlacement,
    key: String,
    header: Option<HeaderName>,
    method: PaddingMethod,
}

trait XhttpPaddingEntropy: Send + Sync + 'static {
    fn fill(&self, destination: &mut [u8]) -> Result<(), PaddingGenerationError>;
}

#[derive(Clone, Debug)]
struct SystemXhttpPaddingEntropy {
    random: SystemRandom,
}

impl SystemXhttpPaddingEntropy {
    fn new() -> Self {
        Self {
            random: SystemRandom::new(),
        }
    }
}

impl XhttpPaddingEntropy for SystemXhttpPaddingEntropy {
    fn fill(&self, destination: &mut [u8]) -> Result<(), PaddingGenerationError> {
        self.random
            .fill(destination)
            .map_err(|_| PaddingGenerationError::Unavailable)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingGenerationError {
    InvalidRange,
    Unavailable,
    AllocationFailed,
    InvalidHeaderValue,
    LengthOverflow,
}

fn sample_below(
    entropy: &dyn XhttpPaddingEntropy,
    upper_exclusive: u32,
) -> Result<u32, PaddingGenerationError> {
    if upper_exclusive == 0 {
        return Err(PaddingGenerationError::InvalidRange);
    }
    let threshold = upper_exclusive.wrapping_neg() % upper_exclusive;
    loop {
        let mut bytes = [0_u8; 4];
        entropy.fill(&mut bytes)?;
        let sample = u32::from_ne_bytes(bytes);
        if sample >= threshold {
            return Ok(sample % upper_exclusive);
        }
    }
}

fn generate_padding(
    method: PaddingMethod,
    target: usize,
    entropy: &dyn XhttpPaddingEntropy,
) -> Result<String, PaddingGenerationError> {
    match method {
        PaddingMethod::RepeatX => repeat_x(target),
        PaddingMethod::Tokenish => tokenish_padding(target, entropy).or_else(|error| {
            if error == PaddingGenerationError::Unavailable {
                repeat_x(target)
            } else {
                Err(error)
            }
        }),
    }
}

fn repeat_x(target: usize) -> Result<String, PaddingGenerationError> {
    let mut value = String::new();
    value
        .try_reserve_exact(target)
        .map_err(|_| PaddingGenerationError::AllocationFailed)?;
    value.extend(std::iter::repeat_n('X', target));
    Ok(value)
}

fn tokenish_padding(
    target: usize,
    entropy: &dyn XhttpPaddingEntropy,
) -> Result<String, PaddingGenerationError> {
    let initial = target
        .checked_mul(5)
        .and_then(|length| length.checked_add(3))
        .map(|length| length / 4)
        .ok_or(PaddingGenerationError::LengthOverflow)?
        .max(1);
    let mut output = String::new();
    output
        .try_reserve(
            initial
                .checked_add(TOKENISH_MAX_ADJUSTMENTS)
                .ok_or(PaddingGenerationError::LengthOverflow)?,
        )
        .map_err(|_| PaddingGenerationError::AllocationFailed)?;

    let limit = 256_u16 - (256_u16 % 62_u16);
    let mut random = [0_u8; 256];
    while output.len() < initial {
        entropy.fill(&mut random)?;
        for byte in random {
            if u16::from(byte) >= limit {
                continue;
            }
            if let Some(&ch) = BASE62.get(usize::from(byte) % BASE62.len()) {
                output.push(char::from(ch));
            }
            if output.len() == initial {
                break;
            }
        }
    }

    let mut adjust = 'X';
    for _ in 0..TOKENISH_MAX_ADJUSTMENTS {
        let length = hpack_huffman_encoded_len(output.as_bytes())
            .ok_or(PaddingGenerationError::LengthOverflow)?;
        if length.abs_diff(target) <= TOKENISH_VALIDATION_TOLERANCE {
            return Ok(output);
        }
        if length < target {
            output.push(adjust);
            adjust = if adjust == 'X' { 'Z' } else { 'X' };
        } else if output.len() > 1 {
            output.pop();
        } else {
            return Ok(output);
        }
    }
    Ok(output)
}

/// # Errors
///
/// Returns `PaddingGenerationError` if validation, state transition, or transport execution fails.
pub fn system_tokenish_padding(target: usize) -> Result<String, PaddingGenerationError> {
    tokenish_padding(target, &SystemXhttpPaddingEntropy::new())
}

fn hpack_huffman_encoded_len(value: &[u8]) -> Option<usize> {
    let bits = value.iter().try_fold(0_usize, |total, byte| {
        let bits_len = *HPACK_HUFFMAN_CODE_LENGTHS.get(usize::from(*byte))?;
        total.checked_add(usize::from(bits_len))
    })?;
    bits.checked_add(7).map(|bits| bits / 8)
}

// RFC 7541 Appendix B code lengths. H2 HPACK and H3 QPACK share this table.
const HPACK_HUFFMAN_CODE_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn padding_header_value(value: &str) -> Result<HeaderValue, PaddingGenerationError> {
    HeaderValue::from_str(value).map_err(|_| PaddingGenerationError::InvalidHeaderValue)
}

fn request_host<T>(request: &Request<T>) -> Option<&str> {
    request
        .uri()
        .authority()
        .map(http::uri::Authority::as_str)
        .or_else(|| {
            request
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok())
        })
}

fn parse_host_and_port(raw: &str, allow_unbracketed_ipv6: bool) -> Option<(&str, Option<u16>)> {
    if raw.is_empty() {
        return None;
    }
    if allow_unbracketed_ipv6 && raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((raw, None));
    }
    if let Some(after_bracket) = raw.strip_prefix('[') {
        let (inside, tail) = after_bracket.split_once(']')?;
        if inside.is_empty() || (!tail.is_empty() && !tail.starts_with(':')) || tail == ":" {
            return None;
        }
        let authority = raw.parse::<http::uri::Authority>().ok()?;
        let _ = authority
            .host()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))?;
        return Some((inside, authority.port_u16()));
    }
    let authority = raw.parse::<http::uri::Authority>().ok()?;
    let port = authority.port_u16();
    if raw.contains(':') && port.is_none() {
        return None;
    }
    let host = if port.is_some() {
        raw.rsplit_once(':')?.0
    } else {
        raw
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

fn hosts_equal(request_host: &str, configured_host: &str) -> bool {
    if request_host.eq_ignore_ascii_case(configured_host) {
        return true;
    }
    matches!(
        (
            request_host.parse::<std::net::Ipv6Addr>(),
            configured_host.parse::<std::net::Ipv6Addr>(),
        ),
        (Ok(left), Ok(right)) if left == right
    )
}

fn host_matches(request: &str, configured: &str) -> bool {
    let Some((req_host, req_port)) = parse_host_and_port(request, false) else {
        return false;
    };
    let Some((cfg_host, cfg_port)) = parse_host_and_port(configured, true) else {
        return false;
    };
    if !hosts_equal(req_host, cfg_host) {
        return false;
    }
    match cfg_port {
        Some(port) => req_port == Some(port),
        None => true,
    }
}

fn urlish_query(value: &[u8]) -> Option<&[u8]> {
    if malformed_percent_escape(value) {
        return None;
    }
    let question = value.iter().position(|byte| *byte == b'?');
    let start = question.map_or(value.len(), |index| index + 1);
    let tail = value.get(start..)?;
    let end = tail
        .iter()
        .position(|byte| *byte == b'#')
        .unwrap_or(tail.len());
    tail.get(..end)
}

fn malformed_percent_escape(value: &[u8]) -> bool {
    let mut index = 0_usize;
    while let Some(&byte) = value.get(index) {
        if byte != b'%' {
            index += 1;
            continue;
        }
        if value
            .get(index + 1)
            .and_then(|byte| hex_value(*byte))
            .is_none()
            || value
                .get(index + 2)
                .and_then(|byte| hex_value(*byte))
                .is_none()
        {
            return true;
        }
        index += 3;
    }
    false
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn query_value<'query>(raw_query: &'query [u8], key: &[u8]) -> Cow<'query, [u8]> {
    Cow::Owned(query_first_bytes(raw_query, key))
}

fn valid_cookie_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().copied().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9'
                    | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~'
            )
        })
}

#[cfg(test)]
mod tests;
