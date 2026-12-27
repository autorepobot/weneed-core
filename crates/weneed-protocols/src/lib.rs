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

//! Core proxy protocols, server/client protocol runtimes, upper-layer transports
//! (WS, gRPC, Legacy HTTP, `HTTPUpgrade`, mKCP, VLESS QUIC, XHTTP application/server/outbounds),
//! DNS inbounds, and shared protocol infrastructure for Weneed-Core.
//!
//! Strictly acyclic in the workspace DAG: depends on `weneed-platform-net`,
//! `weneed-tls-certs`, `weneed-dns`, `weneed-stream-transport`, XHTTP, and wire/session crates,
//! with zero dependency on `weneed-runtime`.

#[cfg(any(test, feature = "test-support"))]
pub mod h2_legacy_reset_test_proof {
    pub use weneed_xhttp::h2_legacy_reset_test_proof::*;
    pub use crate::tls_bridge::exact_application_proof;
}
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod vless_raw_vision_tests {
    fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![content_type, version[0], version[1]];
        wire.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    fn tls_handshake(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut out = vec![handshake_type, length[1], length[2], length[3]];
        out.extend_from_slice(body);
        out
    }

    pub(crate) fn tls13_client_hello_record() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(1);
        body.push(0);
        let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        tls_record(22, [0x03, 0x01], &tls_handshake(1, &body))
    }

    pub(crate) fn tls13_server_hello_record() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        tls_record(22, [0x03, 0x03], &tls_handshake(2, &body))
    }

    pub(crate) fn tls13_app_record(payload: &[u8]) -> Vec<u8> {
        tls_record(23, [0x03, 0x03], payload)
    }
}


// =========================================================================
// Seam modules bridging `weneed-protocols` <-> `weneed-runtime`
// =========================================================================

#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
pub mod adaptive_udp_nat_pool;
pub mod dial_detour_hooks;
pub mod dial_failover;
#[cfg(feature = "udp-relay")]
mod framed_udp;
pub mod hooks;
pub mod inbound_listener;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod plain_tcp;
pub mod policy_types;
pub mod reverse;
#[cfg(any(
    feature = "transport-quic",
    feature = "transport-xhttp-h3",
    feature = "transport-tuic",
    feature = "transport-hysteria2",
    all(feature = "transport-nowhere", feature = "quic")
))]
pub mod quic_happy_eyeballs;
pub mod stats_hooks;
pub mod tcp_session;
pub mod tls_bridge;
pub mod tproxy_udp_nat;
#[cfg(all(
    any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "macos"),
    feature = "experimental-vless-raw-async"
))]
pub mod transparent_inbound;
#[cfg(feature = "udp-relay")]
pub mod udp_association;
#[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
pub mod udp_hooks;

// =========================================================================
// Extracted Protocol, Server, Inbound, and Upper-Transport Modules
// =========================================================================

pub mod connection_policy;
pub mod dns_inbound;
pub mod doh_inbound;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod quic_dns_inbound;
pub mod inbound_accounts;
pub mod server_network;
pub mod server_resolution;
pub mod sniffer;

// WireGuard
pub mod wireguard;

// AnyTLS
pub mod anytls_accounts;
#[cfg(feature = "transport-anytls")]
pub mod anytls_client;
#[cfg(feature = "transport-anytls")]
pub mod anytls_inbound;
#[cfg(feature = "transport-anytls")]
pub mod anytls_native;
#[cfg(feature = "transport-anytls")]
pub mod anytls_stream;
pub mod anytls_uot;

#[cfg(feature = "quic")]
pub mod quic_endpoint;
#[cfg(feature = "quic")]
pub mod quic_socket;
#[cfg(all(test, any(feature = "transport-tuic", feature = "transport-hysteria2")))]
#[path = "unit_tests/pooled_quic_tests.rs"]
mod pooled_quic_tests;

// Hysteria 2 & Realm
pub mod hysteria2;
pub mod hysteria_realm;

// TUIC v5
pub mod tuic;

// Nowhere (NW3)
#[cfg(feature = "transport-nowhere")]
pub mod nowhere;

// Shadowsocks
pub mod shadowsocks_accounts;
pub mod shadowsocks_crypto;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod shadowsocks_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod shadowsocks_outbound;
pub mod shadowsocks_replay;
pub mod shadowsocks_stream;
pub mod shadowsocks_udp;

// Trojan
pub mod trojan_accounts;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_inbound;
pub mod trojan_protocol;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_shadowsocks;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod trojan_udp;

// VMess
pub mod vmess_accounts;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_inbound_transports;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vmess_raw_io;

// VLESS & Raw / TLS / Reality Async Server Stack
#[cfg(feature = "experimental-vless-raw-async")]
pub mod encryption_server_async_buffer;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod plain_vless_server;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_server_policy;
pub mod plain_vless_tcp;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_bridge;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_establish;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_observe;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_relay;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_server_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod raw_tls_async;
#[cfg(feature = "experimental-vless-raw-async")]
mod relay_read;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_app;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_buffer;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_cpu;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_handshake;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_observe;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod reality_server_plan;
#[cfg(any(test, feature = "test-support"))]
pub mod reality_h2_peer;
#[cfg(any(test, feature = "test-support"))]
pub mod test_ports;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod tls_vless_server;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_encryption_server_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_encryption_server_async_vision;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_inbound_transports;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub mod vless_quic;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_body;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_codec;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_io;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod vless_raw_state;
pub mod vless_reverse;
#[cfg(any(
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
pub mod vless_server_udp;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
pub mod vless_stream_server;

// SOCKS / HTTP Proxy / Direct / SNI Router / Inbound Common
#[cfg(feature = "experimental-vless-raw-async")]
pub mod direct_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod http_proxy_inbound;
#[cfg(all(
    feature = "experimental-vless-raw-async",
    any(feature = "transport-ws", feature = "transport-httpupgrade")
))]
mod inbound_carrier;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_detour;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_fallback;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod inbound_reality;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_socks_frontend;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_socks_relay;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_socks_results;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod native_socks_transport;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod sni_router;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod socks_async_auth;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod socks_async_session;
pub mod socks_handshake;
pub mod socks_listener;
#[cfg(feature = "experimental-vless-raw-async")]
pub mod socks_raw_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
mod socks_relay_error_observation;
pub mod socks_session;

// Upper Transports: WebSocket, gRPC, Legacy HTTP, HTTPUpgrade, mKCP, XHTTP application/server/outbounds
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
pub(crate) mod h2_receive_windows;
#[cfg(feature = "transport-grpc")]
pub mod grpc_client;
pub mod grpc_policy;
#[cfg(feature = "transport-grpc")]
pub mod grpc_response_drain;
#[cfg(feature = "transport-grpc")]
pub mod grpc_server;
#[cfg(feature = "transport-grpc")]
pub mod grpc_server_session;
#[cfg(feature = "transport-grpc")]
pub mod grpc_transport;
#[cfg(feature = "transport-grpc")]
pub mod grpc_vision_relay;
#[cfg(feature = "transport-httpupgrade")]
pub mod http_upgrade_server;
#[cfg(feature = "transport-legacy-http")]
pub mod legacy_http;
#[cfg(feature = "transport-legacy-http")]
pub mod legacy_http_server;
#[cfg(feature = "transport-mkcp")]
pub mod mkcp;
#[cfg(feature = "transport-ws")]
pub mod ws_core;
pub mod ws_resolution;
#[cfg(feature = "transport-ws")]
pub mod ws_server_session;
#[cfg(feature = "transport-ws")]
pub mod ws_transport;
#[cfg(feature = "transport-xhttp")]
mod xhttp_h1_close;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h1_outbound;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h1_packet_outbound;
#[cfg(feature = "transport-xhttp")]
mod xhttp_post_response;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_h2_outbound;
#[cfg(feature = "transport-xhttp-h3")]
pub mod xhttp_h3_outbound;
#[cfg(feature = "experimental-h3")]
#[cfg_attr(feature = "transport-xhttp-h3", path = ".")]
pub mod xhttp_h3_server {
    pub use weneed_xhttp::xhttp_h3_server::*;
    #[cfg(feature = "transport-xhttp-h3")]
    #[path = "xhttp_h3_inbound.rs"]
    pub mod inbound;
}
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_server;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_stream_io;
#[cfg(feature = "transport-xhttp")]
pub mod xhttp_tcp_tasks;
#[cfg(any(
    test,
    feature = "test-support",
    feature = "transport-xhttp",
    feature = "experimental-h1-async",
    feature = "experimental-h3"
))]
pub mod xhttp_vless_application;
#[cfg(any(
    test,
    feature = "test-support",
    feature = "transport-xhttp",
    feature = "experimental-h1-async",
    feature = "experimental-h3"
))]
pub mod xhttp;

// =========================================================================
// Public protocol types and service interfaces
// =========================================================================

pub use weneed_dns::config_driven_dns::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, ConfiguredNetworkOwnerFailure,
    ConfiguredNetworkReport, ConfiguredNetworkSpawnError, ConfiguredRealityTargetError,
    ConfiguredTcpDialer, PreparedDnsPlan,
};
pub use connection_policy::{
    AdmittedPolicySession, PolicyEnforcer, PolicyRejectReason, UdpRateDrop,
};
pub use weneed_stream_transport::deadline::{RealityClientDeadlinePolicy, RealityClientPhase, RealityClientPolicyError};
#[cfg(feature = "experimental-vless-raw-async")]
pub use encryption_server_async_buffer::EncryptionServerBufferSnapshot;
pub use weneed_stream_transport::error::{
    RealityClientBuildError, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityServerBuildError,
};
pub use weneed_platform_net::event_bus::{EventBus, EventDelivery, EventRecord, EventSubscription};
pub use grpc_policy::{
    GrpcCorePolicy, GrpcFailureKind, GrpcRemoteReset, GrpcRequestEnd, GrpcResponseCompletion,
    GrpcResponsePolicy, GrpcSendSnapshot,
};
#[cfg(feature = "transport-grpc")]
pub use grpc_client::GrpcClientSnapshot;
#[cfg(feature = "transport-grpc")]
pub use grpc_server::GrpcServerRunReport;
#[cfg(feature = "transport-grpc")]
pub use grpc_transport::GrpcDeadlineHandle;
pub use weneed_tls_certs::live_reload::ResourceReloadSnapshot;
pub use weneed_platform_net::log_runtime::{AccessLogRecord, DnsQueryLogRecord, LogRuntime};
#[cfg(feature = "transport-mkcp")]
pub use mkcp::{MkcpClientSnapshot, MkcpDriverFailure};
pub use weneed_platform_net::network_authority::{
    ConfirmedBindingLoss, NetworkAdmissionError, NetworkAuthority, NetworkAuthoritySnapshot,
    NetworkCandidate, NetworkInterfaceIdentity, NetworkPath, NetworkSource, NetworkSourceError,
    NetworkSourceSnapshot, NetworkUpdateOutcome, PathId, PathLease, ResolverScope,
};
pub use weneed_platform_net::network_causal::{
    NETWORK_CAUSAL_EVENT_CAPACITY, NETWORK_CAUSAL_EXPORT_LIMIT, NetworkCancellationCause,
    NetworkCausalEvent, NetworkCausalEventKind, NetworkCausalExport, NetworkCausalSummary,
    NetworkOwnerKind, NetworkTransportOperation,
};
pub use weneed_platform_net::network_monitor::{
    Completeness as NetworkCompleteness, FactScope as NetworkFactScope, NetworkChangeNotifier,
    NetworkChangeSource, NetworkFactReducer, NetworkMonitor, NetworkMonitorObserver,
    NetworkMonitorStatus, Observation as NetworkObservation, ScopeSnapshot as NetworkScopeSnapshot,
};
#[cfg(windows)]
pub use weneed_platform_net::network_monitor::WindowsNetworkSource;
pub use weneed_platform_net::ntp_clock::{NtpClock, NtpSnapshot};
#[cfg(feature = "experimental-vless-raw-async")]
pub use plain_vless_server::{
    PlainVlessServer, PlainVlessServerBuildError, PlainVlessServerPolicy,
    PlainVlessServerPolicyError, PlainVlessServerRunReport, PlainVlessServerServeError,
    RawServerExecution,
};
pub use plain_vless_tcp::{
    PlainVlessTcpService, PlainVlessTcpServiceBuildError, PlainVlessTcpServiceError,
    VlessTcpService,
};
pub use weneed_platform_net::platform_network::{
    AllowAllSocketPolicy, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkError, PlatformNetworkPurpose, PlatformNetworkReport,
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy,
    PlatformSocketRef,
};
pub use policy_types::{
    AcceptStopSignal, CoreHostPolicy, CoreHostPolicyError, CoreVlessClientConfig,
    GroupCancellation, UnixDialBuffers,
};
#[cfg(target_os = "linux")]
pub use policy_types::LinuxNetnsHandle;
#[cfg(feature = "experimental-vless-raw-async")]
pub use raw_server_async_observe::RawServerAsyncSnapshot;
pub use weneed_stream_transport::reality_client::{EstablishedRealityClient, RealityClientConnector, RealityClientStream};
pub use weneed_stream_transport::reality_server::RealityServer;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_buffer::RealityHandshakeBufferSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_cpu::RealityCpuSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_observe::RealityServerAsyncSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_plan::{RealityVlessServer, RealityVlessServerBuildError};
pub use server_resolution::{LegacyResolutionSnapshot, legacy_resolution_snapshot};
pub use weneed_stream_transport::server_service::{
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use native_socks_results::CoreNativeSocksMemorySnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_auth::{SocksAsyncAuthReport, SocksAsyncAuthSnapshot};
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_session::{
    AsyncSocksDirectionCounters, AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksWriteFailure,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_session::AsyncSocksSessionTimings;
pub use socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshake, SocksHandshakeError,
    SocksHandshakeIoError, SocksHandshakePolicy, SocksHandshakePolicyError,
    SocksHandshakeRejection, SocksHandshakeResponse, SocksHandshakeResponsePhase, SocksHandshakeStep,
};
pub use socks_listener::{SocksListenerPolicy, SocksListenerPolicyError};
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawAcknowledgement,
    RawSessionFailure,
};
pub use socks_session::{
    SocksRelayDirection, SocksRelayOperation, SocksSessionError, SocksSessionPolicy,
    SocksSessionPolicyError,
};
pub use stats_hooks::{
    ActiveConnectionCounters, ActiveConnectionGuard, ActiveConnectionSnapshot,
    MAX_CONNECTION_NOTES_BYTES, NewConnectionMetadata, ScopeCounterSnapshot,
    StatsConnectionsDisabledError, StatsRuntimeSnapshot, StatsUserKey, StatsUserRef,
    UserCounterSnapshot, format_vless_account_id,
};
pub use weneed_stream_transport::socks_types::TcpDispatchError;
#[cfg(feature = "experimental-vless-raw-async")]
pub use tls_vless_server::{
    TlsVlessServer, TlsVlessServerBuildError, TlsVlessServerPolicy, TlsVlessServerPolicyError,
    TlsVlessServerRunReport, TlsVlessServerServeError,
};
pub use weneed_stream_transport::vision_direct::VisionDirectIo;
pub use weneed_stream_transport::vision_transforms::VisionRelayError;
pub use weneed_stream_transport::vision_stream::{
    SystemPaddingEntropy, SystemPaddingEntropyError, VisionClientReadHalf, VisionClientWriteHalf,
    VisionStream, vision_client_halves,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use weneed_stream_transport::vless::DecryptedVlessRequest;
pub use anytls_accounts::{
    AnyTlsAuthOutcome, AnyTlsAuthenticatedUser, AnyTlsInboundRuntime, AnyTlsPatchError,
    AnyTlsUserView,
};
pub use hysteria2::{
    Hysteria2AuthOutcome, Hysteria2AuthenticatedUser, Hysteria2InboundRuntime, Hysteria2PatchError,
    Hysteria2UserView,
};
pub use hysteria_realm::{
    HysteriaRealmAuthOutcome, HysteriaRealmAuthenticatedUser, HysteriaRealmInboundRuntime,
    HysteriaRealmPatchError, HysteriaRealmUserView,
};
pub use trojan_accounts::{
    TrojanAuthOutcome, TrojanAuthenticatedUser, TrojanInboundRuntime, TrojanPatchError,
    TrojanUserView,
};
pub use tuic::{
    TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime, TuicPatchError, TuicUserView,
};
pub use vmess_accounts::{
    VmessAuthOutcome, VmessAuthenticatedUser, VmessInboundRuntime, VmessPatchError, VmessUserView,
};
pub use shadowsocks_accounts::{
    ShadowsocksInboundRuntime, ShadowsocksPatchError, ShadowsocksUserView,
};
pub use weneed_stream_transport::vless::{
    AcceptedPlainVlessInbound, AcceptedVlessInbound, EstablishedPlainVlessInbound,
    EstablishedPlainVlessOutbound, EstablishedVlessInbound, PendingPlainVlessOutbound,
    PlainVlessInboundRuntime, PlainVlessOutboundRuntime, VlessBodyMode, VlessEncryptionError,
    VlessInboundRuntime, VlessOutboundRuntime, VlessPatchError, VlessRuntimeBuildError,
    VlessRuntimeError, VlessTransport, VlessUserView,
};
pub use weneed_stream_transport::vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
#[cfg(feature = "quic")]
pub use weneed_quic_transport::QuicTransportSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_native::VlessRawPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_state::{
    VlessRawBodyMode, VlessRawEncryptionHandshake, VlessRawFailure, VlessRawFailureKind,
    VlessRawIoSnapshot, VlessRawPhase, VlessRawSecurity,
};
pub use weneed_reality_server_flight::CancellationToken;
pub use weneed_reality_server_runtime::{
    AcceptedConnection, AuthenticatedRelayHandoff, AuthenticatedRelayTermination,
    AuthenticatedSession, CancellationAwareAuthenticatedSession, PendingRealityConnection,
    RealityListenerError, RealityServerAlpnProfile,
};
pub use weneed_tls_certs::{RawTlsConfigError, ktls_fallback_warning_count};
pub use weneed_transport_core::diag_observe as h2_diag_observe;
#[cfg(feature = "experimental-vision-observation")]
pub use weneed_vision_core::{
    VISION_OBSERVATION_RECORD_LIMIT, VisionObservation, VisionObservationDirection,
    VisionObservationEvent, VisionObservationRecord, VisionObservationSession,
    VisionObservationSnapshot,
};
#[cfg(feature = "transport-ws")]
pub use ws_transport::{
    TlsClosureSnapshot, TlsFailureObservation, TlsFailureOperation, TlsFailureSource,
    WsClosureFailure, WsClosureSnapshot, WsFailureOperation, WsLocalCloseObservation,
    WsPeerCloseObservation, WsProtocolCloseBoundary, WsRetirementError, WsRetirementErrorSource,
    WsRetirementOutcome,
};
#[cfg(any(
    test,
    feature = "test-support",
    feature = "transport-xhttp",
    feature = "experimental-h1-async",
    feature = "experimental-h3"
))]
pub use xhttp::*;
pub use weneed_stream_transport::http1::{
    H1BodyFraming, H1ChunkDecoder, H1ChunkProgress, H1CodecError, H1CodecLimits,
    H1CodecLimitsError, H1EncodedRequest, H1HeadDecode, H1Header, H1RequestHead, H1RequestToEncode,
    H1ResponseHead, H1ResponseToEncode, H1StreamingResponseToEncode, H1Version,
    decode_h1_request_head, decode_h1_response_head, encode_h1_request, encode_h1_response,
    encode_h1_streaming_response_head,
};
#[cfg(any(test, feature = "test-support"))]
pub use weneed_xhttp::xhttp_h1_server::{
    H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS, H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES,
    H1ServerConnectionDiagnostic, H1ServerConnectionDiagnosticPhase,
    H1ServerConnectionDiagnosticReport, H1ServerConnectionDiagnostics,
};

// =========================================================================
// Test-Support Shared Helpers (NEVER enabled in production builds)
// =========================================================================

#[cfg(any(test, feature = "test-support"))]
#[path = "unit_tests/network_notification_test_source.rs"]
pub mod network_notification_test_source;

// =========================================================================
// Extracted Standalone Protocol Unit Tests
// =========================================================================

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/trojan_external_interop_tests.rs"]
mod trojan_external_interop_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vless_raw_tls_fragment_tests.rs"]
mod vless_raw_tls_fragment_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_encryption_tests.rs"]
mod raw_server_async_encryption_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_tests.rs"]
mod raw_server_async_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/raw_server_async_tls_tests.rs"]
mod raw_server_async_tls_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/tls_ech_ktls_tests.rs"]
mod tls_ech_ktls_tests;

#[cfg(all(
    test,
    any(
        feature = "transport-xhttp",
        feature = "transport-legacy-http",
        feature = "transport-grpc"
    )
))]
#[path = "unit_tests/h2_receive_window_wire_tests.rs"]
mod h2_receive_window_wire_tests;

#[cfg(test)]
mod seam_tests;
