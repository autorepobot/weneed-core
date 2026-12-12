#![recursion_limit = "256"]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Executable socket and lifecycle adapters for the independent Rust core.
//!
//! Protocol state remains in the frozen lower-layer crates. This crate owns
//! real sockets, absolute deadlines, cancellation polling, and the handoff
//! from a completed transport handshake to long-lived application I/O.

#[cfg(feature = "tun-tcp")]
mod tun_runtime_bridge;
#[cfg(feature = "tun-tcp")]
#[cfg_attr(test, path = "unit_tests")]
pub mod tun_core {
    pub use weneed_tun_platform::tun_core::*;
    pub use crate::tun_runtime_bridge::{PreparedTunCore, TunCore};
    #[cfg(test)]
    #[allow(
        unused_imports,
        reason = "shared test prelude imported by sibling unit_tests submodules via super::*"
    )]
    use {
        crate::{
            CoreHostPolicy, NetworkAuthority, NetworkChangeSource, PlatformNetwork,
            TcpDispatchError, TcpDispatcherReport,
            native_socks_transport::NativeSocksWrite as _,
            socks_raw_async_session::RawUploadReady,
            vless_raw_state::RawCounters,
        },
        std::io,
        std::net::SocketAddr,
        std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        std::time::{Duration, Instant},
        weneed_config_adapter::CoreConfigPlan,
        weneed_reality_server_flight::CancellationToken,
        weneed_routing_core::{AddressSelector, DomainName, ResolveError, ResolveQuery, Resolver},
        weneed_tun_tcp::{MemoryPacketIo, OwnedPacketIo},
    };
    #[cfg(test)]
    #[path = "tun_core_stop_order_tests.rs"]
    mod stop_order_tests;
    #[cfg(test)]
    #[path = "tun_core_owner_tests.rs"]
    mod owner_tests;
    #[cfg(test)]
    #[path = "tun_core_protocol_identity_tests.rs"]
    mod protocol_identity_tests;
    #[cfg(test)]
    #[path = "inline/tun_core_extended_tests.rs"]
    mod extended_tun_core_tests;
}
#[cfg(all(test, feature = "tun-tcp"))]
#[path = "unit_tests/tun_core_tests.rs"]
mod tun_core_tests;
#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_dns::tun_dns;
#[cfg(feature = "tun-tcp")]
pub(crate) use weneed_tun_platform::tun_udp;
#[cfg(feature = "tun-tcp")]
mod tun_udp_outbound;
#[cfg(all(test, feature = "tun-tcp"))]
#[path = "unit_tests/tun_udp_tests.rs"]
mod tun_udp_tests;
#[cfg(all(windows, feature = "tun-tcp"))]
pub use weneed_tun_platform::tun_windows;
#[cfg(all(windows, feature = "tun-tcp"))]
pub(crate) use weneed_tun_platform::windows_wintun_runtime;
#[cfg(all(windows, feature = "tun-tcp"))]
pub use windows_wintun_runtime::WindowsSystemTunOptions;
#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
pub(crate) use weneed_tun_platform::linux_tun_runtime;
#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
pub use linux_tun_runtime::LinuxSystemTunOptions;
#[cfg(all(target_os = "android", feature = "tun-tcp"))]
pub(crate) use weneed_tun_platform::android_tun_runtime;
#[cfg(all(target_os = "android", feature = "tun-tcp"))]
pub use android_tun_runtime::AndroidSystemTunOptions;
#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
pub(crate) use weneed_tun_platform::darwin_tun_runtime;
#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
pub use darwin_tun_runtime::DarwinSystemTunOptions;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub(crate) use weneed_tun_platform::freebsd_tun_runtime;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub use freebsd_tun_runtime::FreeBsdSystemTunOptions;

mod dns_runtime_bridge;
pub(crate) mod config_driven_dns {
    pub use weneed_dns::config_driven_dns::*;
    pub use crate::dns_runtime_bridge::{
        prepare_dns_plan, prepare_dns_plan_with_remote,
        prepare_dns_plan_with_remote_and_quic_limits,
    };
    #[cfg(test)]
    pub use crate::dns_runtime_bridge::prepare_dns_plan_with_remote_and_quic;
}
mod rule_set_fetcher;
mod rule_set_manager;
#[cfg(test)]
#[path = "unit_tests/rule_set_runtime_tests.rs"]
mod rule_set_runtime_tests;
pub(crate) use weneed_protocols::dns_inbound;
mod config_driven_reality_h2;
pub(crate) use weneed_platform_net::connection_budget;
pub use weneed_protocols::connection_policy;
mod api_runtime_bridge;
#[cfg_attr(test, path = "unit_tests")]
pub mod api_runtime {
    pub use weneed_api::api_runtime::*;
    pub(crate) use crate::api_runtime_bridge::build_api_ui_network;
    #[cfg(test)]
    #[path = "inline/api_runtime_core_tests.rs"]
    mod tests;
}
pub use weneed_protocols::inbound_accounts;
pub use weneed_xhttp::proxy_protocol;
pub use weneed_platform_net::system_proxy;
mod core_host;
pub use config_driven_dns::dhcp::set_process_dhcp_test_override;
pub use config_driven_dns::mdns::set_process_mdns_test_endpoint;
pub use platform_network::LocalDnsTestOverrides;
pub use system_proxy::set_process_default_registry_key;
pub use weneed_platform_net::event_bus;
pub(crate) use weneed_protocols::grpc_policy;
pub use weneed_platform_net::log_runtime;
#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_platform_net::anti_dpi;
pub(crate) mod happy_eyeballs;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_platform_net::listener_socket;
pub(crate) mod unix_outbound;
pub(crate) use weneed_platform_net::netns_runtime;
pub use netns_runtime::bootstrap_linux_userns_for_config_json;
pub mod ntp_sync;
pub mod outbound_group;
pub(crate) use weneed_platform_net::process_info;
pub use process_info::{
    HostNetworkAttributesOverride, clear_host_network_attributes_override,
    current_host_network_attributes_override, set_host_network_attributes_override,
};
pub use weneed_routing_core::HostNetworkType;
pub mod route_mode;
pub(crate) mod dial_detour;
#[cfg(any(feature = "experimental-vless-raw-async", feature = "tun-tcp"))]
#[cfg_attr(all(test, feature = "tun-tcp"), path = "unit_tests")]
pub(crate) mod wireguard {
    pub use weneed_protocols::wireguard::*;
    #[cfg(all(test, feature = "tun-tcp"))]
    #[path = "wireguard_integration_tests.rs"]
    mod integration_tests;
}
pub use connection_policy::{AdmittedPolicySession, PolicyEnforcer, PolicyRejectReason, UdpRateDrop};
pub use event_bus::{EventBus, EventDelivery, EventRecord, EventSubscription};
pub use log_runtime::{AccessLogRecord, DnsQueryLogRecord, LogRuntime};
pub use ntp_sync::{NtpClock, NtpSnapshot};
pub use outbound_group::{
    GroupCancellation, OutboundGroupMemberSnapshot, OutboundGroupRegistry, OutboundGroupSelectError,
    OutboundGroupSnapshot,
};
pub use route_mode::{RouteModeController, RouteModeSelectError, RouteModeSnapshot};
pub use grpc_policy::{
    GrpcCorePolicy, GrpcFailureKind, GrpcRemoteReset, GrpcRequestEnd, GrpcResponseCompletion,
    GrpcResponsePolicy, GrpcSendSnapshot,
};
#[cfg(feature = "transport-grpc")]
pub(crate) use weneed_protocols::grpc_client;
#[cfg(feature = "transport-grpc")]
pub(crate) use weneed_protocols::grpc_transport;
#[cfg(feature = "transport-mkcp")]
pub(crate) use weneed_protocols::mkcp;
#[cfg(feature = "transport-mkcp")]
pub use mkcp::{MkcpClientSnapshot, MkcpDriverFailure};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub(crate) use weneed_protocols::vless_quic;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub use vless_quic::QuicTransportSnapshot;
#[cfg(feature = "transport-grpc")]
pub use grpc_client::GrpcClientSnapshot;
#[cfg(feature = "transport-grpc")]
pub use grpc_transport::GrpcDeadlineHandle;
#[cfg(feature = "transport-grpc")]
pub(crate) use weneed_protocols::grpc_server;
#[cfg(all(test, feature = "transport-grpc"))]
pub(crate) use weneed_xhttp::grpc_wire;
#[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_platform_net::prefixed_io;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_xhttp::sing_mux;
#[cfg(feature = "transport-httpupgrade")]
pub(crate) use weneed_protocols::http_upgrade_server;
#[cfg(feature = "transport-grpc")]
pub use grpc_server::GrpcServerRunReport;
#[cfg(feature = "experimental-vless-raw-async")]
mod core_host_raw_native;
#[cfg(all(test, feature = "transport-grpc"))]
#[path = "unit_tests/grpc_close_tests.rs"]
mod grpc_close_tests;
#[cfg(test)]
#[path = "unit_tests/grpc_core_tests.rs"]
mod grpc_core_tests;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::direct_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::inbound_detour;
#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ),
    feature = "experimental-vless-raw-async"
))]
pub(crate) use weneed_tun_platform::transparent_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
mod outbound_mux_pool;
#[cfg(feature = "experimental-vless-raw-async")]
mod proxy_outbound;
#[cfg(feature = "experimental-vless-raw-async")]
mod raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
mod routing_resolution;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::sni_router;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vmess_raw_native;
#[cfg(feature = "transport-ws")]
pub(crate) use weneed_protocols::ws_core;
#[cfg(all(test, feature = "transport-ws"))]
#[path = "unit_tests/ws_core_tests.rs"]
mod ws_core_tests;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::ws_resolution;
#[cfg(feature = "transport-ws")]
pub(crate) use weneed_protocols::ws_server_session;
#[cfg(feature = "transport-ws")]
pub use weneed_protocols::ws_transport;
#[cfg(feature = "experimental-vless-raw-async")]
pub use tcp_outbound::raw::CoreNativeRawSocksPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
pub use core_host_raw_native::{
    CoreNativeRawSocksReport, CoreNativeRawSocksSessionRecord, CoreNativeRawSocksSnapshot,
};
#[cfg(feature = "transport-ws")]
pub use ws_transport::{
    TlsClosureSnapshot, TlsFailureObservation, TlsFailureOperation, TlsFailureSource,
    WsClosureFailure, WsClosureSnapshot, WsFailureOperation, WsLocalCloseObservation,
    WsPeerCloseObservation, WsProtocolCloseBoundary, WsRetirementError, WsRetirementErrorSource,
    WsRetirementOutcome,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::inbound_reality;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vless_inbound_transports;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vmess_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vmess_inbound_transports;
#[cfg(feature = "transport-anytls")]
pub(crate) use weneed_protocols::anytls_client;
#[cfg(feature = "transport-anytls")]
pub(crate) use weneed_protocols::anytls_inbound;
#[cfg(feature = "transport-anytls")]
pub(crate) use weneed_protocols::anytls_native;
#[cfg(feature = "transport-anytls")]
pub(crate) use weneed_protocols::anytls_stream;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::anytls_uot;
pub use weneed_protocols::anytls_accounts;
#[cfg_attr(all(test, feature = "transport-hysteria2"), path = "unit_tests")]
pub mod hysteria2 {
    pub use weneed_protocols::hysteria2::*;
    #[cfg(all(test, feature = "transport-hysteria2"))]
    #[path = "inline/hysteria2_tests.rs"]
    mod tests;
}
pub use weneed_protocols::hysteria_realm;
pub use weneed_protocols::trojan_accounts;
#[cfg_attr(all(test, feature = "transport-tuic"), path = "unit_tests")]
pub mod tuic {
    pub use weneed_protocols::tuic::*;
    #[cfg(all(test, feature = "transport-tuic"))]
    #[path = "tuic_tests.rs"]
    mod tests;
}
pub use weneed_protocols::vmess_accounts;
pub use weneed_protocols::shadowsocks_accounts;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::shadowsocks_inbound;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::shadowsocks_outbound;
#[cfg(all(test, feature = "tun-tcp"))]
pub(crate) use weneed_protocols::shadowsocks_stream;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::trojan_inbound;
pub use weneed_protocols::trojan_protocol;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::trojan_raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::trojan_udp;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_protocols::vless_raw_body;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_protocols::vless_raw_codec;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vless_raw_core_tests.rs"]
mod vless_raw_core_tests;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vless_raw_encryption_tests.rs"]
mod vless_raw_encryption_tests;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vless_raw_io;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vless_raw_native;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::vless_raw_state;
pub use weneed_protocols::vless_reverse;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vless_raw_vision_tests.rs"]
mod vless_raw_vision_tests;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_native::VlessRawPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
pub use vmess_raw_native::VmessRawPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::socks_raw_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_session::AsyncSocksSessionTimings;
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawAcknowledgement,
    RawSessionFailure,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use vless_raw_state::{
    VlessRawBodyMode, VlessRawEncryptionHandshake, VlessRawFailure, VlessRawFailureKind,
    VlessRawIoSnapshot, VlessRawPhase, VlessRawSecurity,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_xhttp::native_frontend_owner;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::native_socks_frontend;
#[cfg(feature = "experimental-vless-raw-async")]
mod tcp_inbound;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "."]
pub(crate) mod http_proxy_inbound {
    #[path = "unit_tests/inline/http_proxy_inbound_tests.rs"]
    mod tests;
}
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::native_socks_results;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::native_socks_transport;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::socks_async_auth;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::socks_async_session;
#[cfg(feature = "experimental-vless-raw-async")]
pub use native_socks_results::CoreNativeSocksMemorySnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_auth::{SocksAsyncAuthReport, SocksAsyncAuthSnapshot};
#[cfg(feature = "experimental-vless-raw-async")]
pub use socks_async_session::{
    AsyncSocksDirectionCounters, AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksWriteFailure,
};
#[cfg(feature = "experimental-vless-raw-async")]
mod core_host_raw_server;
pub(crate) use weneed_xhttp::deadline;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::encryption_server_async_buffer;
pub(crate) use weneed_xhttp::error;
#[cfg(feature = "transport-legacy-http")]
pub(crate) use weneed_protocols::legacy_http_server;
#[cfg(feature = "transport-xhttp")]
pub(crate) use weneed_protocols::xhttp_server;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::plain_vless_server;
pub(crate) use weneed_protocols::plain_vless_tcp;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::raw_server_async;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_protocols::raw_server_async_bridge;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::raw_server_async_observe;
#[cfg(test)]
pub(crate) use weneed_tls_certs::cert_crypto;
#[cfg(test)]
pub(crate) use weneed_tls_certs::cert_http;
mod tls_runtime_bridge;
mod protocols_runtime_bridge;
mod xhttp_runtime_bridge;
pub(crate) mod cert_manager {
    pub(crate) use weneed_tls_certs::cert_manager::*;
    pub(crate) use crate::tls_runtime_bridge::PreparedCertificateManagerRuntimeExt;
    #[cfg(test)]
    pub(crate) use crate::tls_runtime_bridge::RuntimeCertUrlTransport;
}
#[cfg(test)]
#[path = "unit_tests/native_certificates_and_acme_tests.rs"]
mod native_certificates_and_acme_tests;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/native_vless_reverse_tests.rs"]
mod native_vless_reverse_tests;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub(crate) mod raw_tls_config {
    pub(crate) use weneed_tls_certs::raw_tls_config::*;
    #[cfg(test)]
    pub(crate) use crate::tls_runtime_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
}
pub use weneed_tls_certs::ktls_fallback_warning_count;
mod core_reload;
pub use core_reload::{
    CoreReloadError, CoreReloadHost, CoreReloadOptions, CoreReloadSnapshot,
};
pub(crate) use weneed_tls_certs::live_reload;
pub(crate) use weneed_tls_certs::ech_client;
pub use live_reload::ResourceReloadSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::reality_server_async_buffer;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::reality_server_async_cpu;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::reality_server_async_handshake;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::reality_server_async_observe;
pub use weneed_tls_certs::RawTlsConfigError;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_protocols::raw_tls_async;
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::tls_vless_server;
#[cfg(feature = "experimental-vless-raw-async")]
pub use tls_vless_server::{
    TlsVlessServer, TlsVlessServerBuildError, TlsVlessServerPolicy, TlsVlessServerPolicyError,
    TlsVlessServerRunReport, TlsVlessServerServeError,
};
pub(crate) use weneed_platform_net::network_authority;
pub(crate) use weneed_platform_net::network_causal;
pub(crate) use weneed_platform_net::network_monitor;
#[cfg(all(test, any(feature = "transport-grpc", feature = "tun-tcp")))]
pub(crate) use weneed_protocols::network_notification_test_source;
pub(crate) use weneed_platform_net::platform_network;
#[cfg(windows)]
pub use network_monitor::WindowsNetworkSource;
pub use network_monitor::{
    Completeness as NetworkCompleteness, FactScope as NetworkFactScope,
    Observation as NetworkObservation, ScopeSnapshot as NetworkScopeSnapshot,
};
pub use network_monitor::{
    NetworkChangeNotifier, NetworkChangeSource, NetworkFactReducer, NetworkMonitor,
    NetworkMonitorObserver, NetworkMonitorStatus,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::reality_vless_server;
pub use weneed_transport_core::diag_observe as h2_diag_observe;
pub(crate) use weneed_xhttp::reality_async;
pub(crate) use weneed_xhttp::reality_client;
pub(crate) use weneed_xhttp::reality_server;
pub(crate) use weneed_xhttp::reality_xhttp_h1;
pub(crate) use weneed_xhttp::reality_xhttp_h2;
pub(crate) use weneed_protocols::reality_xhttp_h2_endpoint;
pub(crate) use weneed_xhttp::server_service;
pub(crate) use weneed_protocols::socks_frontend_io;
pub(crate) use weneed_protocols::socks_handshake;
#[cfg_attr(test, path = "unit_tests")]
pub(crate) mod socks_listener {
    pub use weneed_protocols::socks_listener::*;
    #[cfg(test)]
    #[path = "inline/socks_listener_tests.rs"]
    mod tests;
}
#[cfg_attr(test, path = "unit_tests")]
pub(crate) mod socks_session {
    pub use weneed_protocols::socks_session::*;
    #[cfg(test)]
    #[path = "inline/socks_session_tests.rs"]
    mod tests;
}
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_protocols::server_network;
#[cfg(all(
    test,
    any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    )
))]
#[path = "."]
pub(crate) mod vless_server_udp {
    #[path = "unit_tests/vless_server_udp_tests.rs"]
    mod tests;
}
pub(crate) use weneed_protocols::server_resolution;
pub use server_resolution::{LegacyResolutionSnapshot, legacy_resolution_snapshot};
mod tcp_dispatcher;
mod tcp_outbound;
pub(crate) use weneed_xhttp::vision_direct;
pub(crate) use weneed_xhttp::vision_relay;
pub(crate) use weneed_xhttp::vision_stream;
pub(crate) use weneed_xhttp::vless;
#[cfg(test)]
pub(crate) use weneed_xhttp::vless_encryption_handshake;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
pub(crate) use weneed_protocols::vless_encryption_server_async;
pub(crate) use weneed_xhttp::vless_encryption_stream;
pub(crate) use weneed_xhttp::xhttp_application_request;
pub(crate) use weneed_xhttp::xhttp_h1_application_router;
pub(crate) use weneed_xhttp::xhttp_h2_packet_backpressure;
pub use xhttp_h2_packet_backpressure::{H2PacketBackpressureSnapshot, H2PacketRequestEnd};

pub(crate) use weneed_api::stats_runtime;
pub use stats_runtime::{
    ActiveConnectionCounters, ActiveConnectionGuard, ActiveConnectionSnapshot,
    MAX_CONNECTION_NOTES_BYTES, NewConnectionMetadata, ScopeCounterSnapshot, StatsCollector,
    StatsRuntimeSnapshot, StatsUserKey, StatsUserRef, UserCounterSnapshot,
    format_vless_account_id,
};

#[cfg(feature = "experimental-h1-async")]
pub(crate) use weneed_xhttp::xhttp_h1_close_observation;
pub(crate) use weneed_xhttp::xhttp_h1_codec;
#[cfg(feature = "transport-xhttp")]
pub(crate) use weneed_protocols::xhttp_h1_outbound;
#[cfg(feature = "transport-xhttp")]
pub(crate) use weneed_protocols::xhttp_h1_packet_outbound;
pub(crate) use weneed_xhttp::xhttp_h1_server;
pub(crate) use weneed_xhttp::xhttp_h2_application_router;
pub(crate) use weneed_xhttp::xhttp_h2_connection;
pub(crate) use weneed_xhttp::xhttp_h2_request_envelope;
#[cfg(feature = "transport-xhttp-h3")]
pub(crate) use weneed_protocols::xhttp_h3_outbound;
#[cfg(feature = "transport-xhttp")]
pub(crate) use weneed_protocols::xhttp_h2_outbound;
#[cfg(feature = "experimental-h3")]
pub(crate) use weneed_protocols::xhttp_h3_server;
#[cfg(all(test, feature = "transport-xhttp-h3"))]
#[path = "unit_tests/xhttp_mixed_listener_tests.rs"]
mod xhttp_mixed_listener_tests;
pub(crate) use weneed_xhttp::xhttp_packet_application;
pub use xhttp_packet_application::PacketAdmissionRejection;
pub(crate) use weneed_xhttp::xhttp_packet_materialize;
#[cfg(feature = "transport-xhttp")]
pub(crate) use weneed_protocols::xhttp_tcp_tasks;
pub(crate) use weneed_xhttp::xhttp_packet_request;
pub(crate) use weneed_xhttp::xhttp_packet_up_server;
pub(crate) use weneed_xhttp::xhttp_session_registry;
#[cfg(all(test, any(feature = "transport-grpc", feature = "experimental-vless-raw-async")))]
pub(crate) use weneed_xhttp::xhttp_request_cancellation;
pub(crate) use weneed_protocols::xhttp_vless_application;


pub use config_driven_dns::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, ConfiguredNetworkOwnerFailure,
    ConfiguredNetworkReport, ConfiguredNetworkSpawnError, ConfiguredRealityTargetError,
    ConfiguredTcpDialer, PreparedDnsPlan, prepare_dns_plan,
};
pub use rule_set_manager::{RuleSetManagerSnapshot, RuleSetStartupError};
pub use config_driven_reality_h2::{
    ConfigDrivenDnsNetworkFactory, ConfigDrivenEndpointBuildFailure, ConfigDrivenH2ParentFailure,
    ConfigDrivenH2RunReport, ConfigDrivenNetworkBuildContext, ConfigDrivenNetworkBuildFailure,
    ConfigDrivenNetworkBuildResult, ConfigDrivenNetworkContractError,
    ConfigDrivenNetworkDependencies, ConfigDrivenNetworkFactory, ConfigDrivenRealityH2BuildError,
    ConfigDrivenRealityH2CapabilityError, ConfigDrivenRealityH2Control,
    ConfigDrivenRealityH2Policy, ConfigDrivenRealityH2RunReport, ConfigDrivenRealityH2Runtime,
    ConfigDrivenRealityH2ShutdownError, ConfigDrivenResolver, ConfigDrivenTargetResolutionFailure,
    ConfigDrivenTcpDialer,
};
pub use core_host::{
    ConfiguredCoreInstanceBuilder, CoreCleanupFailure, CoreControl, CoreHostPolicy,
    CoreHostPolicyError, CoreInstance, CoreInstanceBuilder, CoreLifecycleState,
    CoreListenerRunReport, CorePrepareError, CoreRunReport, CoreRuntimeFailure,
    CoreSocksExecutionMode, CoreStartError, CoreStartFailure, CoreStatus, CoreVlessClientConfig,
    CoreVlessEndpointStartFailure,
    CoreWaitError, DrainOutcome, PreparedCorePlan,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use core_host_raw_server::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, VlessServerCoreReport,
    VlessServerInboundReport,
};
pub use deadline::{RealityClientDeadlinePolicy, RealityClientPhase, RealityClientPolicyError};
#[cfg(feature = "experimental-vless-raw-async")]
pub use encryption_server_async_buffer::EncryptionServerBufferSnapshot;
pub use error::{
    RealityClientBuildError, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityServerBuildError,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use plain_vless_server::{
    PlainVlessServer, PlainVlessServerBuildError, PlainVlessServerPolicy,
    PlainVlessServerPolicyError, PlainVlessServerRunReport, PlainVlessServerServeError,
    RawServerExecution,
};
pub use plain_vless_tcp::{
    PlainVlessTcpService, PlainVlessTcpServiceBuildError, PlainVlessTcpServiceError,
    PlainVlessTcpServiceTermination, VlessTcpService,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use raw_server_async_observe::RawServerAsyncSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_buffer::RealityHandshakeBufferSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_cpu::RealityCpuSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_server_async_observe::RealityServerAsyncSnapshot;
#[cfg(feature = "experimental-vless-raw-async")]
pub use reality_vless_server::{RealityVlessServer, RealityVlessServerBuildError};
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/core_host_raw_server_tests.rs"]
mod core_host_raw_server_tests;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/reality_vless_server_tests.rs"]
mod reality_vless_server_tests;
pub use network_authority::{
    ConfirmedBindingLoss, NetworkAdmissionError, NetworkAuthority, NetworkAuthoritySnapshot,
    NetworkCandidate, NetworkInterfaceIdentity, NetworkPath, NetworkSource, NetworkSourceError,
    NetworkSourceSnapshot, NetworkUpdateOutcome, PathId, PathLease, ResolverScope,
};
pub use network_causal::{
    NETWORK_CAUSAL_EVENT_CAPACITY, NETWORK_CAUSAL_EXPORT_LIMIT, NetworkCancellationCause,
    NetworkCausalEvent, NetworkCausalEventKind, NetworkCausalExport, NetworkCausalSummary,
    NetworkOwnerKind, NetworkTransportOperation,
};
pub use platform_network::{
    AllowAllSocketPolicy, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkError, PlatformNetworkPurpose, PlatformNetworkReport,
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy,
    PlatformSocketRef,
};
pub use reality_client::{EstablishedRealityClient, RealityClientConnector, RealityClientStream};
pub use reality_server::RealityServer;
pub use reality_xhttp_h1::{RealityXhttpH1ConnectionError, RealityXhttpH1ConnectionService};
pub use reality_xhttp_h2::{RealityXhttpH2ConnectionError, RealityXhttpH2ConnectionService};
pub use reality_xhttp_h2_endpoint::{
    RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError, RealityXhttpH2EndpointHandle,
    RealityXhttpH2EndpointPolicy, RealityXhttpH2EndpointPolicyError, RealityXhttpH2EndpointReport,
    RealityXhttpH2EndpointShutdownError,
};
pub use server_service::{
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError,
};
pub use socks_frontend_io::{
    SocksFrontendRestoreFailure, SocksFrontendSocketFailure, SocksFrontendSocketOperation,
};
pub use socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshake, SocksHandshakeError,
    SocksHandshakeIoError, SocksHandshakePolicy, SocksHandshakePolicyError,
    SocksHandshakePrimaryFailure, SocksHandshakeRejection, SocksHandshakeResponse,
    SocksHandshakeResponsePhase, SocksHandshakeStep, SocksHandshakeTimeoutOperation,
    perform_socks_handshake,
};
pub use socks_listener::{
    BoundSocksListener, PreparedSocksListener, SocksListenerBindError, SocksListenerBuildError,
    SocksListenerFailureCategory, SocksListenerPolicy, SocksListenerPolicyError,
    SocksListenerReport, SocksListenerRunReport, SocksListenerService, SocksListenerStartError,
    SocksListenerTermination, prepare_socks_listener,
};
pub use socks_session::{
    SocksRelayDirection, SocksRelayIoFact, SocksRelayIoStage, SocksRelayOperation,
    SocksReplyPrimaryFailure, SocksSessionDispatcher, SocksSessionError, SocksSessionPolicy,
    SocksSessionPolicyError, SocksSessionTermination, serve_socks_session,
};
pub use tcp_dispatcher::{
    EstablishedTcpAbortHandle, EstablishedTcpReadHalf, EstablishedTcpSession,
    EstablishedTcpWriteHalf, TcpDispatchError, TcpDispatchOutcome, TcpDispatcher,
    TcpDispatcherBuildError, TcpDispatcherReport,
};
pub use vision_direct::VisionDirectIo;
pub use vision_relay::{VisionRelayError, relay_vision_tcp};
pub use vision_stream::{
    SystemPaddingEntropy, SystemPaddingEntropyError, VisionClientReadHalf, VisionClientWriteHalf,
    VisionStream, vision_client_halves,
};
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
pub use vless::{
    AcceptedPlainVlessInbound, AcceptedVlessInbound, EstablishedPlainVlessInbound,
    EstablishedPlainVlessOutbound, EstablishedVlessInbound, PendingPlainVlessOutbound,
    PlainVlessInboundRuntime, PlainVlessOutboundRuntime, VlessBodyMode, VlessEncryptionError,
    VlessInboundRuntime, VlessOutboundRuntime, VlessPatchError, VlessRuntimeBuildError,
    VlessRuntimeError, VlessTransport, VlessUserView,
};
pub use vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
pub use weneed_reality_server_flight::CancellationToken;
pub use weneed_reality_server_runtime::{
    AcceptedConnection, AuthenticatedRelayHandoff, AuthenticatedRelayTermination,
    AuthenticatedSession, CancellationAwareAuthenticatedSession, PendingRealityConnection,
    RealityListenerError, RealityServerAlpnProfile,
};
#[cfg(feature = "experimental-vision-observation")]
pub use weneed_vision_core::{
    VISION_OBSERVATION_RECORD_LIMIT, VisionObservation, VisionObservationDirection,
    VisionObservationEvent, VisionObservationRecord, VisionObservationSession,
    VisionObservationSnapshot,
};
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
pub use xhttp_h2_request_envelope::{XhttpH2RequestEnvelope, XhttpH2RequestEnvelopeBuildError};
#[cfg(feature = "experimental-h3")]
pub use weneed_xhttp::xhttp_h3_config::{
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
#[cfg(feature = "transport-xhttp-h3")]
pub use xhttp_h3_server::inbound::XhttpH3RequestCounts;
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
pub use xhttp_vless_application::{
    XhttpVlessApplicationError, XhttpVlessApplicationTermination, XhttpVlessDirection,
    XhttpVlessDirectionError,
};



#[cfg(test)]
pub(crate) mod h2_legacy_reset_test_proof {
    pub(crate) use weneed_xhttp::h2_legacy_reset_test_proof::*;
}



#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/native_proxy_protocol_and_system_proxy_tests.rs"]
mod native_proxy_protocol_and_system_proxy_tests;

#[cfg(test)]
#[path = "unit_tests/native_dns_fakeip_tests.rs"]
mod native_dns_fakeip_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/native_mux_and_bind_tests.rs"]
mod native_mux_and_bind_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/native_ech_client_tests.rs"]
mod native_ech_client_tests;

#[cfg(all(test, feature = "tun-tcp"))]
#[path = "unit_tests/native_tun_stack_tests.rs"]
mod native_tun_stack_tests;

#[cfg(all(test, feature = "transport-anytls", feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/anytls_native_tests.rs"]
mod anytls_native_tests;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/trojan_native_tests.rs"]
mod trojan_native_tests;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vmess_aead_native_tests.rs"]
mod vmess_aead_native_tests;


#[cfg(all(test, windows, feature = "tun-tcp", feature = "transport-anytls"))]
#[path = "unit_tests/integrated_protocol_lifecycle_tests.rs"]
mod integrated_protocol_lifecycle_tests;

#[cfg(all(
    test,
    any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    )
))]
#[path = "unit_tests/leased_udp_tests.rs"]
mod leased_udp_tests;

#[cfg(all(test, windows))]
#[path = "unit_tests/system_proxy_wsb_tests.rs"]
mod system_proxy_wsb_tests;

#[cfg(test)]
#[path = "unit_tests/cert_manager_runtime_tests.rs"]
mod cert_manager_runtime_tests;

#[cfg(all(test, any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
#[path = "unit_tests/doq_core_tests.rs"]
mod doq_core_tests;

#[cfg(test)]
#[path = "unit_tests/test_ports.rs"]
pub(crate) mod test_ports;
