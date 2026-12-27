// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;

use http::header::CACHE_CONTROL;
use http::{HeaderMap, HeaderValue, StatusCode};
use weneed_transport_core::{PacketInboxError, PacketUpAccept};

use crate::xhttp_application_request::{ExtractedMetadata, XhttpApplicationRequestPlan};
use crate::xhttp_packet_up_server::PacketUpServerError;
use crate::xhttp_session_registry::{XhttpSessionRegistry, XhttpSessionRegistryError};

/// Diagnostic fact from the exact registry admission error. This does not
/// change the existing HTTP rejection or imply a cause for older missing logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketAdmissionRejection {
    pub observed_at: std::time::Instant,
    pub sequence: u64,
    pub payload_bytes: usize,
    pub payload_capacity: usize,
    pub session_sha256: [u8; 32],
    pub packet_error: Option<PacketUpServerError>,
    pub original_debug: Box<str>,
}

impl PacketAdmissionRejection {
    fn observed(
        error: &XhttpSessionRegistryError,
        session: &str,
        sequence: u64,
        bytes: usize,
        capacity: usize,
    ) -> Self {
        let mut debug = format!("{error:?}");
        let mut end = debug.len().min(512);
        while !debug.is_char_boundary(end) {
            end -= 1;
        }
        debug.truncate(end);
        Self {
            observed_at: std::time::Instant::now(),
            sequence,
            payload_bytes: bytes,
            payload_capacity: capacity,
            session_sha256: weneed_stream_transport::hooks::sha256_bytes(session.as_bytes()),
            packet_error: match error {
                XhttpSessionRegistryError::PacketUp(error) => Some(*error),
                _ => None,
            },
            original_debug: debug.into_boxed_str(),
        }
    }
}

#[derive(Clone)]
pub struct XhttpPacketApplication {
    plan: XhttpApplicationRequestPlan,
    registry: XhttpSessionRegistry,
}

impl XhttpPacketApplication {
    pub const fn new(plan: XhttpApplicationRequestPlan, registry: XhttpSessionRegistry) -> Self {
        Self { plan, registry }
    }

    pub const fn plan(&self) -> &XhttpApplicationRequestPlan {
        &self.plan
    }

    pub const fn registry(&self) -> &XhttpSessionRegistry {
        &self.registry
    }

    pub async fn admit_packet_up(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        response_headers: HeaderMap,
        peer: Option<SocketAddr>,
    ) -> XhttpPacketApplicationResponse {
        self.admit_packet_up_with_wait(metadata, payload, response_headers, None, peer)
            .await
    }

    pub async fn admit_packet_up_h1(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        response_headers: HeaderMap,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> XhttpPacketApplicationResponse {
        self.admit_packet_up_with_wait(
            metadata,
            payload,
            response_headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(context)),
            peer,
        )
        .await
    }

    pub async fn admit_packet_up_h2(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        response_headers: HeaderMap,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> XhttpPacketApplicationResponse {
        self.admit_packet_up_with_wait(
            metadata,
            payload,
            response_headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(context)),
            peer,
        )
        .await
    }

    pub(crate) async fn admit_packet_up_with_wait(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        mut response_headers: HeaderMap,
        wait_for_capacity: Option<
            crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>,
        >,
        peer: Option<SocketAddr>,
    ) -> XhttpPacketApplicationResponse {
        let Ok(sequence) = metadata.sequence.parse::<u64>() else {
            return XhttpPacketApplicationResponse::rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                response_headers,
            );
        };
        let offered_bytes = payload.len();
        let offered_capacity = payload.capacity();
        let admitted = self.registry
            .admit_for_response(&metadata.session_id, sequence, payload, wait_for_capacity, peer)
            .await;
        let native = self.plan.is_native();
        let post = match admitted {
            Ok(post) => post,
            Err(error) => {
                let mut response = XhttpPacketApplicationResponse::rejected(
                    packet_up_rejection_status(&error, native),
                    response_headers,
                );
                response.rejection = Some(PacketAdmissionRejection::observed(
                    &error,
                    &metadata.session_id,
                    sequence,
                    offered_bytes,
                    offered_capacity,
                ));
                return response;
            }
        };
        if native && post.accepted != PacketUpAccept::New {
            return XhttpPacketApplicationResponse::rejected(StatusCode::CONFLICT, response_headers);
        }

        response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        XhttpPacketApplicationResponse {
            turn: if native { post.turn } else { None },
            rejection: None,
            status: StatusCode::OK,
            headers: response_headers,
            outcome: XhttpPacketApplicationOutcome::Admitted(post.accepted),
        }
    }
}

pub struct XhttpPacketApplicationResponse {
    turn: Option<crate::xhttp_packet_up_server::ResponseTurn>,
    rejection: Option<PacketAdmissionRejection>,
    status: StatusCode,
    headers: HeaderMap,
    outcome: XhttpPacketApplicationOutcome,
}

impl XhttpPacketApplicationResponse {
    pub(crate) const fn waiting_for_space(&self) -> bool {
        self.turn.is_some()
    }

    pub(crate) async fn finish_on_wire(&mut self) {
        if let Some(turn) = self.take_turn()
            && !turn.wait().await
        {
            // Already admitted: never return a capacity refusal that could
            // invite a retry of these bytes.
            self.status = StatusCode::INTERNAL_SERVER_ERROR;
            self.outcome = XhttpPacketApplicationOutcome::Rejected;
        }
    }

    pub(crate) fn take_turn(&mut self) -> Option<crate::xhttp_packet_up_server::ResponseTurn> {
        self.turn.take()
    }

    pub fn take_rejection(&mut self) -> Option<PacketAdmissionRejection> {
        self.rejection.take()
    }

    fn rejected(status: StatusCode, headers: HeaderMap) -> Self {
        Self {
            turn: None,
            rejection: None,
            status,
            headers,
            outcome: XhttpPacketApplicationOutcome::Rejected,
        }
    }

    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, XhttpPacketApplicationOutcome) {
        (self.status, self.headers, self.outcome)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpPacketApplicationOutcome {
    Admitted(PacketUpAccept),
    Rejected,
}

fn packet_up_rejection_status(error: &XhttpSessionRegistryError, native: bool) -> StatusCode {
    match error {
        XhttpSessionRegistryError::InvalidSessionId => StatusCode::BAD_REQUEST,
        XhttpSessionRegistryError::ClientAuthForbidden => StatusCode::FORBIDDEN,
        XhttpSessionRegistryError::SessionCapacityExceeded => StatusCode::SERVICE_UNAVAILABLE,
        XhttpSessionRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::PacketBudgetExceeded | PacketInboxError::ByteBudgetExceeded,
        )) if native => StatusCode::SERVICE_UNAVAILABLE,
        XhttpSessionRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::DuplicatePayloadConflict | PacketInboxError::SequenceExhausted,
        )) if native => StatusCode::CONFLICT,
        XhttpSessionRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::PayloadTooLarge { .. },
        )) => StatusCode::PAYLOAD_TOO_LARGE,
        XhttpSessionRegistryError::ApplicationConflict
        | XhttpSessionRegistryError::UploadSourceConflict
        | XhttpSessionRegistryError::DuplicateStreamUp => StatusCode::CONFLICT,
        XhttpSessionRegistryError::NoTokioRuntime
        | XhttpSessionRegistryError::ApplicationPolicy(_)
        | XhttpSessionRegistryError::SessionNotFound
        | XhttpSessionRegistryError::ApplicationAlreadyTaken
        | XhttpSessionRegistryError::ApplicationClosed
        | XhttpSessionRegistryError::PacketUp(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
