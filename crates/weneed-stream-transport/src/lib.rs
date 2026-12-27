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

//! Stream transports, authenticated TLS and REALITY I/O, and shared framing.
//! HTTP applications own their request handling and protocol-specific policies.

pub mod hooks;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod test_support_helpers;

pub use weneed_tls_certs::RawTlsConfigError;
pub mod socks_types;
pub use socks_types::{
    DispatcherCounters, SocksFrontendRestoreFailure, SocksFrontendSocketFailure,
    SocksFrontendSocketOperation, SocksHandshakeError, SocksHandshakeIoError,
    SocksHandshakePrimaryFailure, SocksHandshakeRejection, SocksHandshakeResponse,
    SocksHandshakeResponsePhase, SocksHandshakeTimeoutOperation, SocksRelayDirection,
    SocksRelayOperation, SocksReplyPrimaryFailure, SocksSessionError, SocksSessionTermination,
    TcpDispatchError, TcpDispatcherReport,
};

pub use weneed_platform_net::network_authority::{PathLease, ResolverScope};
pub use weneed_platform_net::platform_network::{
    AllowAllSocketPolicy, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkError, PlatformNetworkPurpose, PlatformNetworkReport,
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy,
    PlatformSocketRef,
};
pub use weneed_reality_server_flight::CancellationToken;

pub mod deadline;
pub mod error;
pub mod tcp;
pub mod reality_direct;
pub mod vision_direct;
pub mod http1;
pub mod h2_body;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_frontend_owner;
pub mod http_authority;
#[cfg(feature = "transport-httpupgrade")]
pub mod http_upgrade;
#[cfg(feature = "transport-grpc")]
pub mod grpc_wire;
#[cfg(any(
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-legacy-http"
))]
pub mod grpc_activity;
pub mod sing_mux;
pub mod mux_activity;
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
pub mod reality_async;
pub mod reality_client;
pub mod vless;
pub mod vision_stream;
pub mod vision_transforms;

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
pub use vision_direct::VisionDirectIo;
pub use vision_transforms::VisionRelayError;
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
