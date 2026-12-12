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

//! XHTTP / `SplitHTTP`, XMUX, Reality/VLESS/Vision async stream
//! primitives, and shared transport framing extracted from `weneed-runtime`.
//!
//! Strictly acyclic domain crate depending only on `weneed-platform-net`,
//! `weneed-tls-certs`, and frozen lower-layer protocol crates.

pub mod hooks;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod test_support_helpers;

// =========================================================================
// Internal lower-layer compatibility re-exports for moved modules
// =========================================================================

pub(crate) use weneed_platform_net::connection_budget;
pub(crate) use weneed_platform_net::log_runtime;
pub(crate) use weneed_platform_net::network_authority;
pub(crate) use weneed_platform_net::platform_network;
pub(crate) use weneed_platform_net::prefixed_io;
pub(crate) use weneed_tls_certs::browser_tls;
pub(crate) use weneed_tls_certs::live_reload;
pub(crate) mod raw_tls_config {
    pub use weneed_tls_certs::raw_tls_config::*;
    pub use crate::hooks::{AcceptServerTlsOutcome, accept_server_tls_for_config_async};
}
pub use weneed_tls_certs::RawTlsConfigError;
pub use weneed_transport_core::diag_observe as h2_diag_observe;

#[cfg(feature = "transport-xhttp")]
pub(crate) mod xhttp_server {
    pub use crate::hooks::DuplexDispatcher;
}

pub(crate) mod ktls_stream {
    pub use weneed_tls_certs::ktls_stream::*;
    #[cfg(target_os = "linux")]
    pub use crate::hooks::probe_ktls_socket;
    pub use crate::hooks::{
        try_activate_client_ktls, try_activate_reality_client_ktls, try_activate_server_ktls,
    };
}

pub(crate) mod socks_handshake {
    pub use crate::hooks::SocksConnectHost;
}

pub(crate) mod ntp_sync {
    pub use crate::hooks::NtpRealityTimeSource;
    pub use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
}

pub(crate) mod config_driven_dns {
    pub(crate) mod state_store {
        pub(crate) use crate::hooks::sha256_bytes;
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) mod reality_server_async_handshake {
    pub use crate::hooks::AuthenticatedRealityServerProof;
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) mod vless_raw_vision_tests {
    pub(crate) use crate::test_support_helpers::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };
}


pub mod socks_types;
pub use socks_types::{
    DispatcherCounters, SocksFrontendRestoreFailure, SocksFrontendSocketFailure,
    SocksFrontendSocketOperation, SocksHandshakeError, SocksHandshakeIoError,
    SocksHandshakePrimaryFailure, SocksHandshakeRejection, SocksHandshakeResponse,
    SocksHandshakeResponsePhase, SocksHandshakeTimeoutOperation, SocksRelayDirection,
    SocksRelayOperation, SocksReplyPrimaryFailure, SocksSessionError, SocksSessionTermination,
    TcpDispatchError, TcpDispatcherReport,
};

// Lower-layer types referenced at crate root by moved modules
pub use network_authority::{PathLease, ResolverScope};
pub use platform_network::{
    AllowAllSocketPolicy, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkError, PlatformNetworkPurpose, PlatformNetworkReport,
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy,
    PlatformSocketRef,
};
pub use weneed_reality_server_flight::CancellationToken;

// =========================================================================
// Foundation & Framing Modules
// =========================================================================

pub mod deadline;
pub mod error;
pub mod tcp;
pub mod reality_direct;
pub mod vision_direct;
pub mod xhttp_mtls_auth;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_frontend_owner;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod quic_shared;
#[cfg(feature = "transport-httpupgrade")]
pub mod http_upgrade;
#[cfg(feature = "transport-grpc")]
pub mod grpc_wire;
#[cfg(any(feature = "transport-grpc", feature = "transport-xhttp"))]
pub mod grpc_activity;
pub mod sing_mux;
pub mod tcp_http_header;
#[cfg(any(feature = "transport-quic", feature = "transport-mkcp"))]
pub mod udp_fake_header;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod encryption_direct;
pub mod vless_encryption_handshake;
pub mod vless_encryption_stream;
pub mod reality_server;
pub mod server_service;
pub mod proxy_protocol;

// =========================================================================
// Reality / TLS / VLESS / Vision Async Core
// =========================================================================

pub mod reality_async;
pub mod reality_client;
pub mod vless;
pub mod vision_stream;
pub mod vision_relay;
pub mod reality_xhttp_h1;
pub mod reality_xhttp_h2;

// =========================================================================
// XHTTP / XMUX / Session Registry / H1-H2-H3 Family
// =========================================================================

pub mod xhttp_application_request;
pub mod xhttp_client_request;
pub mod xhttp_h1_application_router;
#[cfg(feature = "experimental-h1-async")]
pub mod xhttp_h1_close_observation;
pub mod xhttp_h1_codec;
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
pub mod xhttp_request_cancellation;
pub mod xhttp_session_registry;

// =========================================================================
// Test-Support Instrumentation Probes (never compiled into prod builds)
// =========================================================================





#[cfg(any(test, feature = "test-support"))]
#[path = "unit_tests/h2_legacy_reset_test_proof.rs"]
pub mod h2_legacy_reset_test_proof;


// =========================================================================
// Public Root Re-Exports (matching weneed-runtime API surface)
// =========================================================================

pub use deadline::{RealityClientDeadlinePolicy, RealityClientPhase, RealityClientPolicyError};
pub use error::{
    RealityClientBuildError, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityServerBuildError,
};
pub use reality_client::{EstablishedRealityClient, RealityClientConnector, RealityClientStream};
pub use reality_server::RealityServer;
pub use server_service::{
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError,
};
pub use reality_xhttp_h1::{RealityXhttpH1ConnectionError, RealityXhttpH1ConnectionService};
pub use reality_xhttp_h2::{RealityXhttpH2ConnectionError, RealityXhttpH2ConnectionService};
pub use vision_direct::VisionDirectIo;
pub use vision_relay::{VisionRelayError, relay_vision_tcp, relay_vision_tcp_with_padding};
pub use vision_stream::{
    SystemPaddingEntropy, SystemPaddingEntropyError, VisionClientReadHalf, VisionClientWriteHalf,
    VisionStream, vision_client_halves,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless::DecryptedVlessRequest;
pub use vless::{
    AcceptedPlainVlessInbound, AcceptedVlessInbound, EstablishedPlainVlessInbound,
    EstablishedPlainVlessOutbound, EstablishedVlessInbound, PendingPlainVlessOutbound,
    PlainVlessInboundRuntime, PlainVlessOutboundRuntime, VlessBodyMode, VlessEncryptionError,
    VlessInboundRuntime, VlessOutboundRuntime, VlessPatchError, VlessRuntimeBuildError,
    VlessRuntimeError, VlessTransport, VlessUserView, vision_padding_params,
};
pub use vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
pub use xhttp_application_request::XhttpApplicationRequestPlanError;
pub use xhttp_h1_application_router::{
    H1PacketBackpressureSnapshot, XhttpH1ApplicationRouterBuildError,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointBuildError, XhttpH1PacketEndpointReport,
    XhttpH1PacketServerEndpoint, XhttpH1VlessApplication,
};
#[cfg(feature = "experimental-h1-async")]
pub use xhttp_h1_close_observation::H1CloseObservation;
pub use xhttp_h1_codec::{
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
