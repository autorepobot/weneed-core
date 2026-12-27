#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(any(test, feature = "test-support")),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! XHTTP and `SplitHTTP` request routing, session ownership and HTTP carriers.

pub mod hooks;
#[cfg(feature = "transport-xhttp")]
pub mod upload_boundary;
pub mod xhttp_mtls_auth;
pub use weneed_reality_server_flight::CancellationToken;
pub use weneed_transport_core::diag_observe as h2_diag_observe;

pub mod xhttp_application_request;
pub mod xhttp_client_request;
pub mod xhttp_h1_application_router;
#[cfg(feature = "experimental-h1-async")]
pub mod xhttp_h1_close_observation;
pub mod xhttp_h1_packet_backpressure;
pub mod xhttp_h1_server;
pub mod xhttp_h2_application_router;
pub mod xhttp_h2_connection;
pub mod xhttp_h2_legacy;
pub mod xhttp_h2_packet_backpressure;
pub mod xhttp_h2_request_envelope;
#[cfg(feature = "experimental-h3")]
pub mod xhttp_h3_config;
#[cfg(feature = "experimental-h3")]
pub mod xhttp_h3_server;
pub mod xhttp_packet_application;
pub mod xhttp_packet_encode;
pub mod xhttp_packet_materialize;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_packet_pipeline;
pub mod xhttp_packet_request;
pub mod xhttp_packet_up_server;
pub mod xhttp_session_registry;

#[cfg(any(test, feature = "test-support"))]
#[path = "unit_tests/h2_legacy_reset_test_proof.rs"]
pub mod h2_legacy_reset_test_proof;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/reality_client_native_h2_server_close_tests.rs"]
mod server_close_tests;

pub use xhttp_application_request::XhttpApplicationRequestPlanError;
pub use xhttp_h1_application_router::{
    H1PacketBackpressureSnapshot, XhttpH1ApplicationRouterBuildError,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointBuildError, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint, XhttpH1VlessApplication,
};
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_h1_close_observation::H1CloseObservation;
pub use weneed_stream_transport::http1::{
    H1BodyFraming, H1ChunkDecoder, H1ChunkProgress, H1CodecError, H1CodecLimits,
    H1CodecLimitsError, H1EncodedRequest, H1HeadDecode, H1Header, H1RequestHead, H1RequestToEncode,
    H1ResponseHead, H1ResponseToEncode, H1StreamingResponseToEncode, H1Version,
    decode_h1_request_head, decode_h1_response_head, encode_h1_request, encode_h1_response,
    encode_h1_streaming_response_head,
};
#[cfg(any(test, feature = "test-support"))]
pub use xhttp_h1_server::{
    H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS, H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES,
    H1ServerCancellationState, H1ServerChunkedCompletion, H1ServerConnectionDiagnostic,
    H1ServerConnectionDiagnosticPhase, H1ServerConnectionDiagnosticReport,
    H1ServerConnectionDiagnostics,
};
pub use xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerEndpoint, H1ServerEndpointBuildError,
    H1ServerEndpointReport, H1ServerEndpointShutdownError, H1ServerHandler, H1ServerLifecycle,
    H1ServerPolicy, H1ServerPolicyError, H1ServerRequest, H1ServerResponse, H1ServerSnapshot,
    H1ServerTimeouts, H1ServerTimeoutsError, serve_h1_connection,
};
pub use xhttp_h2_application_router::{
    XhttpH2ApplicationRoute, XhttpH2ApplicationRouter, XhttpH2ApplicationRouterBuildError,
    XhttpH2ApplicationRouterError, XhttpH2HandledRequest, XhttpH2LegacyKind, XhttpH2LegacyRequest,
    XhttpH2RequestOutcome,
};
pub use xhttp_h2_connection::{
    XhttpH2ConnectionError, XhttpH2ConnectionPolicy, XhttpH2ConnectionPolicyError,
    XhttpH2ConnectionReport, XhttpH2ConnectionService, XhttpH2ConnectionServiceBuildError,
};
pub use xhttp_h2_packet_backpressure::{H2PacketBackpressureSnapshot, H2PacketRequestEnd};
pub use xhttp_h2_request_envelope::{XhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError};
#[cfg(feature = "experimental-h3")]
pub use xhttp_h3_config::{
    H3_KEEP_ALIVE_INTERVAL, H3_MAX_CONCURRENT_BIDI_STREAMS, H3_MAX_CONCURRENT_UNI_STREAMS,
    H3_MAX_IDLE_TIMEOUT, H3_RESPONSE_BODY_DRAIN_CAP, H3ClientEndpointPlan,
};
#[cfg(feature = "experimental-h3")]
pub use xhttp_h3_server::{
    H3AdmissionObservation, H3ConnectionCloseObservation, H3LifecycleStage,
    H3RequestFailureObservation, H3RequestFailureScope, H3RequestOperation,
    H3ServerLifecycleSnapshot, XhttpH3ApplicationRouterBuildError, XhttpH3PacketApplicationRouter,
    XhttpH3PacketEndpointBuildError, XhttpH3PacketEndpointObserver, XhttpH3PacketEndpointReport,
    XhttpH3PacketEndpointShutdownError, XhttpH3PacketServerEndpoint,
};
pub use xhttp_packet_application::PacketAdmissionRejection;
pub use xhttp_packet_materialize::{PacketMaterializedHeader, PacketRequestParts};
pub use xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketMetadataMutation, PacketPaddingMutation,
    PacketPayloadMutation, PacketRequestBuildError, PacketRequestMutation, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection, ResolvedPacketFetchHeaders,
};
pub use xhttp_packet_up_server::{
    PacketUpServerError, PacketUpServerInbox, PacketUpServerPolicy, PacketUpServerPolicyError,
    PacketUpServerReader,
};
pub use xhttp_session_registry::{
    XhttpH2ApplicationPolicy, XhttpH2ApplicationPolicyError, XhttpSessionRegistry,
    XhttpSessionRegistryError, XhttpSessionRegistryPolicy,
};
