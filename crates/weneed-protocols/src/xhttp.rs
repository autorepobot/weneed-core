// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Public XHTTP application, session and carrier types for embedders.

#[cfg(feature = "transport-xhttp-h3")]
pub use crate::xhttp_h3_server::inbound::XhttpH3RequestCounts;
#[cfg(feature = "experimental-h3")]
pub use crate::xhttp_h3_server::{
    H3AdmissionObservation, H3ConnectionCloseObservation, H3LifecycleStage,
    H3RequestFailureObservation, H3RequestFailureScope, H3RequestOperation,
    H3ServerLifecycleSnapshot, XhttpH3ApplicationRouterBuildError, XhttpH3PacketApplicationRouter,
    XhttpH3PacketEndpointBuildError, XhttpH3PacketEndpointObserver, XhttpH3PacketEndpointReport,
    XhttpH3PacketEndpointShutdownError, XhttpH3PacketServerEndpoint,
};
pub use crate::xhttp_vless_application::{
    XhttpVlessApplicationError, XhttpVlessApplicationTermination, XhttpVlessDirection,
    XhttpVlessDirectionError,
};
pub use weneed_xhttp::xhttp_application_request::XhttpApplicationRequestPlanError;
pub use weneed_xhttp::xhttp_h1_application_router::{
    H1PacketBackpressureSnapshot, XhttpH1ApplicationRouterBuildError,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointBuildError, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint, XhttpH1VlessApplication,
};
#[cfg(feature = "experimental-h1-async")]
pub use weneed_xhttp::xhttp_h1_close_observation::H1CloseObservation;
pub use weneed_xhttp::xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerEndpoint, H1ServerEndpointBuildError,
    H1ServerEndpointReport, H1ServerEndpointShutdownError, H1ServerHandler, H1ServerLifecycle,
    H1ServerPolicy, H1ServerPolicyError, H1ServerRequest, H1ServerResponse, H1ServerSnapshot,
    H1ServerTimeouts, H1ServerTimeoutsError, serve_h1_connection,
};
pub use weneed_xhttp::xhttp_h2_application_router::{
    XhttpH2ApplicationRoute, XhttpH2ApplicationRouter, XhttpH2ApplicationRouterBuildError,
    XhttpH2ApplicationRouterError, XhttpH2HandledRequest, XhttpH2LegacyKind, XhttpH2LegacyRequest,
    XhttpH2RequestOutcome,
};
pub use weneed_xhttp::xhttp_h2_connection::{
    XhttpH2ConnectionError, XhttpH2ConnectionPolicy, XhttpH2ConnectionPolicyError,
    XhttpH2ConnectionReport, XhttpH2ConnectionService, XhttpH2ConnectionServiceBuildError,
};
pub use weneed_xhttp::xhttp_h2_packet_backpressure::{
    H2PacketBackpressureSnapshot, H2PacketRequestEnd,
};
pub use weneed_xhttp::xhttp_h2_request_envelope::{
    XhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError,
};
#[cfg(feature = "experimental-h3")]
pub use weneed_xhttp::xhttp_h3_config::{
    H3_KEEP_ALIVE_INTERVAL, H3_MAX_CONCURRENT_BIDI_STREAMS, H3_MAX_CONCURRENT_UNI_STREAMS,
    H3_MAX_IDLE_TIMEOUT, H3_RESPONSE_BODY_DRAIN_CAP, H3ClientEndpointPlan,
};
pub use weneed_xhttp::xhttp_packet_application::PacketAdmissionRejection;
pub use weneed_xhttp::xhttp_packet_materialize::{PacketMaterializedHeader, PacketRequestParts};
pub use weneed_xhttp::xhttp_packet_request::{
    PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketMetadataMutation,
    PacketPaddingMutation, PacketPayloadMutation, PacketRequestBuildError, PacketRequestMutation,
    PacketRequestRandom, PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection,
    ResolvedPacketFetchHeaders,
};
pub use weneed_xhttp::xhttp_packet_up_server::{
    PacketUpServerError, PacketUpServerInbox, PacketUpServerPolicy, PacketUpServerPolicyError,
    PacketUpServerReader,
};
pub use weneed_xhttp::xhttp_session_registry::{
    XhttpH2ApplicationPolicy, XhttpH2ApplicationPolicyError, XhttpSessionRegistry,
    XhttpSessionRegistryError, XhttpSessionRegistryPolicy,
};
