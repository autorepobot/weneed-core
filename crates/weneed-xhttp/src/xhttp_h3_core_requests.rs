// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Request-level HTTP/3 XHTTP dispatch state shared by `xhttp_h3_server` and
//! `weneed-runtime`'s `xhttp_h3_inbound`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, StatusCode};
use weneed_config_adapter::XhttpMode;

use super::{
    H3Request, H3RequestOperation, RequestOperationError, ServerShared, XhttpH3RouterResponse,
    is_request_local_transport_end, recv_capped_body, request_operation_error, response_failure,
    write_response,
};
use crate::hooks::H3CoreObserver;
use crate::xhttp_h2_application_router::XhttpH2LegacyKind;
use crate::xhttp_h2_legacy::XhttpH2LegacyExecutor;
use crate::xhttp_h2_request_envelope::{RequestHead, XhttpH2RequestEnvelope};

/// HTTP/3 requests admitted by the config-driven listener, regardless of the
/// eventual VLESS authentication or application outcome.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XhttpH3RequestCounts {
    pub packet_up: usize,
    pub stream_up: usize,
    pub stream_one: usize,
    pub stream_down: usize,
}

pub struct ListenerGroup {
    pub connections: Arc<tokio::sync::Semaphore>,
    pub admissions: Arc<tokio::sync::Semaphore>,
    pub registry_closed: tokio::sync::OnceCell<Result<(), String>>,
}

pub struct CoreRequests {
    pub envelope: XhttpH2RequestEnvelope,
    pub legacy: XhttpH2LegacyExecutor,
    pub raw: Arc<dyn H3CoreObserver>,
    pub modes: Arc<Mutex<XhttpH3RequestCounts>>,
    pub native: bool,
    pub local_addr: SocketAddr,
    pub max_connections: usize,
    pub max_pending_admissions: usize,
    pub group: Option<Arc<ListenerGroup>>,
    pub max_requests_per_connection: usize,
    pub header_limit: u64,
    pub establishment_timeout: Duration,
    pub memory_budget: Option<(Arc<weneed_quic_transport::QuicMemoryBudget>, u64)>,
    pub resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub listener_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
}

impl CoreRequests {
    pub fn counts(&self) -> XhttpH3RequestCounts {
        *self
            .modes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn connection_accepted(&self) {
        // The H3 transport admission checked the negotiated handshake ALPN.
        self.raw.connection_accepted();
        self.raw.tls_handshake_completed();
        self.raw
            .record_alpn(Some(weneed_h3_transport::tls::H3_ALPN));
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep H3 XHTTP core request classification, metadata extraction, and routing in one dispatch"
    )]
    /// # Errors
    ///
    /// Returns `RequestOperationError` if validation, state transition, or transport execution fails.
    pub async fn execute(
        &self,
        request: &mut H3Request,
        shared: &ServerShared,
    ) -> Result<(), RequestOperationError> {
        let (response_headers, padding_eligible) =
            match self.envelope.validate_head(request.request()) {
                RequestHead::Empty { status, headers } => {
                    return write_response(
                        request,
                        XhttpH3RouterResponse::finite(status, headers),
                        &shared.observer,
                    )
                    .await;
                }
                RequestHead::Valid {
                    headers,
                    stream_up_padding_eligible,
                } => (headers, stream_up_padding_eligible),
            };
        let head = request.request();
        let method = head.method().clone();
        let headers = head.headers().clone();
        let router = &shared.router;
        let metadata = match router.metadata(head.uri(), &headers) {
            Ok(metadata) => metadata,
            Err(status) => {
                return write_response(
                    request,
                    XhttpH3RouterResponse::finite(status, response_headers),
                    &shared.observer,
                )
                .await;
            }
        };
        if let Some(status) = router
            .application
            .plan()
            .native_role_rejection(&method, &metadata)
        {
            return write_response(
                request,
                XhttpH3RouterResponse::finite(status, response_headers),
                &shared.observer,
            )
            .await;
        }
        let base_ep = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(
            self.local_addr,
            request.admitted_peer(),
        );
        let resolved_peer = self
            .envelope
            .resolve_request_peer(Some(&base_ep), None, &headers);
        let mode = router.application.plan().mode;
        if !metadata.sequence.is_empty()
            && !metadata.session_id.is_empty()
            && matches!(mode, XhttpMode::Auto | XhttpMode::PacketUp)
        {
            let cap = router
                .application
                .plan()
                .max_payload_bytes
                .saturating_add(1);
            let body = tokio::select! {
                biased;
                () = shared.stop.cancelled() => return Ok(()),
                body = recv_capped_body(request, cap) => body,
            };
            let body = match body {
                Ok(body) => body,
                Err(error) if is_request_local_transport_end(&error) => return Ok(()),
                Err(error) => {
                    return Err(request_operation_error(
                        H3RequestOperation::RequestBody,
                        error,
                    ));
                }
            };
            let mut stopped = request.stopped();
            let admission = crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H3(&shared.stop);
            let mut response = tokio::select! {
                biased;
                () = shared.stop.cancelled() => return Ok(()),
                end = &mut stopped => return stopped_response(end),
                result = router.route_packet(&headers, &body, metadata, response_headers, resolved_peer, Some(admission)) => result,
            };
            drop(body);
            drop(headers);
            if let Some(turn) = response.turn.take() {
                tokio::select! {
                    biased;
                    () = shared.stop.cancelled() => return Ok(()),
                    end = &mut stopped => return stopped_response(end),
                    released = turn.wait() => {
                        if !released {
                            response.status = StatusCode::INTERNAL_SERVER_ERROR;
                        }
                    }
                }
            }
            if response.status == StatusCode::OK {
                self.modes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .packet_up += 1;
            }
            if self.native {
                let mut head = http::Response::new(());
                *head.status_mut() = response.status;
                *head.headers_mut() = response.headers;
                if let Err(error) = request.send_response_head(head).await {
                    return response_failure(H3RequestOperation::ResponseHeaders, error);
                }
                return match request.submit_response_fin().await {
                    Ok(()) => Ok(()),
                    Err(error) => response_failure(H3RequestOperation::ResponseFinish, error),
                };
            }
            return write_response(request, response, &shared.observer).await;
        }

        let session_id = metadata.session_id.into_boxed_str();
        let kind = match (
            mode,
            method == Method::GET,
            session_id.is_empty(),
            metadata.sequence.is_empty(),
        ) {
            (_, true, false, true) if mode != XhttpMode::StreamOne => {
                XhttpH2LegacyKind::StreamDown { session_id }
            }
            (XhttpMode::Auto | XhttpMode::StreamUp, false, false, true) => {
                XhttpH2LegacyKind::StreamUp { session_id }
            }
            (XhttpMode::Auto | XhttpMode::StreamOne | XhttpMode::StreamUp, false, true, true) => {
                XhttpH2LegacyKind::StreamOne
            }
            _ => {
                return write_response(
                    request,
                    XhttpH3RouterResponse::finite(StatusCode::BAD_REQUEST, response_headers),
                    &shared.observer,
                )
                .await;
            }
        };
        let count: fn(&mut XhttpH3RequestCounts) -> &mut usize = match &kind {
            XhttpH2LegacyKind::StreamDown { .. } => |modes| &mut modes.stream_down,
            XhttpH2LegacyKind::StreamUp { .. } => |modes| &mut modes.stream_up,
            XhttpH2LegacyKind::StreamOne => |modes| &mut modes.stream_one,
        };
        self.legacy
            .handle_h3(
                request,
                crate::xhttp_h2_legacy::H3LegacyRequestContext {
                    kind,
                    headers: response_headers,
                    padding_eligible,
                    resolved_peer,
                },
                &shared.observer,
                || {
                    *count(
                        &mut self
                            .modes
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    ) += 1;
                },
            )
            .await
    }
}

fn stopped_response(
    result: Result<Option<u64>, weneed_h3_transport::h3::quic::StreamErrorIncoming>,
) -> Result<(), RequestOperationError> {
    match result {
        Ok(_) => Ok(()),
        Err(error) => response_failure(
            H3RequestOperation::ResponseStop,
            weneed_h3_transport::error::H3Error::H3SendCompletion(error),
        ),
    }
}

#[cfg(test)]
#[test]
fn losing_a_waiting_request_does_not_end_the_listener() {
    use weneed_h3_transport::h3::quic::{ConnectionErrorIncoming, StreamErrorIncoming};

    for connection_error in [
        ConnectionErrorIncoming::Timeout,
        ConnectionErrorIncoming::ApplicationClose { error_code: 0 },
    ] {
        assert!(stopped_response(Err(StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error,
        })).is_ok());
    }
    assert!(stopped_response(Ok(Some(0x10c))).is_ok());
    let unknown = StreamErrorIncoming::Unknown(Box::new(std::io::Error::other("unknown transport failure")));
    assert!(stopped_response(Err(unknown)).is_err());
}
