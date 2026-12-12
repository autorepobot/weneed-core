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
        clippy::allow_attributes_without_reason
    )
)]

//! Multi-platform TUN device adapters, TUN packet engine, TUN bounded UDP & Adaptive Full-Cone
//! engine, and transparent Redirect/TPROXY inbound layer extracted from `weneed-runtime`.
//!
//! Strictly acyclic domain crate depending only on `weneed-platform-net`, `weneed-tls-certs`,
//! `weneed-dns`, `weneed-xhttp`, `weneed-protocols`, `weneed-tun-tcp`, optional
//! `weneed-windows-tun`, and frozen lower-layer crates. Zero `unsafe` code; zero dependency on
//! `weneed-runtime` or `weneed-api`.

pub mod linux_auto_redirect;
pub mod tun_hooks;

// =========================================================================
// Internal lower-layer compatibility re-exports for moved modules
// =========================================================================

#[cfg(feature = "tun-tcp")]
pub(crate) use {
    weneed_dns::config_driven_dns,
    weneed_platform_net::{
        anti_dpi, platform_network,
        network_authority::{NetworkAuthority, PathLease, ResolverScope},
        network_monitor::{NetworkMonitor, NetworkMonitorStatus},
        platform_network::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose},
    },
    weneed_protocols::{
        connection_policy::PolicyEnforcer,
        policy_types::{CoreHostPolicy, GroupCancellation},
        socks_async_session::AsyncSocksSessionError,
        socks_handshake::PendingSocksConnect,
        socks_raw_async_session::{self, AsyncRawSocksSessionTermination},
        vless_raw_state,
    },
    weneed_xhttp::socks_types::TcpDispatcherReport,
};
#[cfg(all(
    any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    ),
    feature = "tun-tcp"
))]
pub(crate) use {
    weneed_platform_net::{event_bus::EventBus, log_runtime::LogRuntime},
    weneed_tls_certs::live_reload,
};
#[cfg(any(
    feature = "tun-tcp",
    all(
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "macos"
        ),
        feature = "experimental-vless-raw-async"
    )
))]
pub(crate) use {
    weneed_dns::tun_dns,
    weneed_platform_net::connection_budget,
    weneed_protocols::{
        native_socks_relay, native_socks_transport,
        socks_handshake::SocksConnectHost,
    },
    weneed_xhttp::socks_types::{SocksSessionError, TcpDispatchError},
};
#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ),
    feature = "experimental-vless-raw-async"
))]
pub(crate) use weneed_protocols::{
    http_proxy_inbound,
    socks_async_session,
    socks_handshake,
    socks_raw_async_session::AsyncRawSocksSessionReport,
    socks_session::SocksSessionPolicy,
};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
pub(crate) use weneed_protocols::{
    connection_policy::AdmittedPolicySession,
    stats_hooks::DynStatsCollector,
};
#[cfg(all(
    target_os = "linux",
    any(feature = "tun-tcp", feature = "experimental-vless-raw-async")
))]
pub(crate) use weneed_platform_net::netns_runtime;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub(crate) use weneed_platform_net::{freebsd_fib_planner, log_runtime};
#[cfg(all(windows, feature = "tun-tcp"))]
pub(crate) use weneed_platform_net::{
    network_authority::{NetworkInterfaceIdentity, NetworkPath},
    network_monitor::{NetworkChangeSource, WindowsNetworkSource},
    platform_network::{
        PlatformAddressFamily, PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy,
        PlatformSocketRef,
    },
    system_proxy,
};
#[cfg(all(test, windows, feature = "tun-tcp"))]
pub(crate) use weneed_platform_net::network_authority::PathId;
#[cfg(all(feature = "tun-tcp", feature = "transport-anytls"))]
pub(crate) use weneed_protocols::anytls_client;
#[cfg(all(feature = "tun-tcp", feature = "transport-grpc"))]
pub(crate) use weneed_protocols::grpc_client;
#[cfg(all(feature = "tun-tcp", feature = "transport-mkcp"))]
pub(crate) use weneed_protocols::mkcp;
#[cfg(all(
    feature = "tun-tcp",
    any(feature = "transport-quic", feature = "transport-xhttp-h3")
))]
pub(crate) use weneed_protocols::vless_quic;
#[cfg(all(test, feature = "tun-tcp"))]
pub(crate) use weneed_platform_net::platform_network::{
    AllowAllSocketPolicy, PlatformNetworkCoverage,
};

#[cfg(feature = "tun-tcp")]
pub(crate) mod tun_udp_outbound {
    #[cfg(test)]
    pub(crate) use weneed_protocols::udp_hooks::TunUdpOpen;
    pub(crate) use weneed_protocols::udp_hooks::{
        TunIcmpEchoRequest, TunUdpDispatcher, TunUdpError, TunUdpFullConePacket, UdpRouteBucket,
    };
}

// =========================================================================
// Extracted TUN & Transparent Proxy Domain Modules
// =========================================================================

#[cfg(feature = "tun-tcp")]
pub mod tun_core;
#[cfg(feature = "tun-tcp")]
pub mod tun_device_verify;
#[cfg(feature = "tun-tcp")]
pub mod tun_udp;
#[cfg(feature = "tun-tcp")]
pub mod tun_udp_adaptive;
pub mod tproxy_udp_nat;
#[cfg(all(unix, feature = "tun-tcp"))]
pub mod unix_tun_helpers;
#[cfg(all(windows, feature = "tun-tcp"))]
pub mod tun_windows;
#[cfg(all(windows, feature = "tun-tcp"))]
pub mod windows_wintun_runtime;
#[cfg(all(windows, feature = "tun-tcp"))]
pub use windows_wintun_runtime::WindowsSystemTunOptions;
#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
pub mod linux_tun_runtime;
#[cfg(all(target_os = "linux", feature = "tun-tcp"))]
pub use linux_tun_runtime::LinuxSystemTunOptions;
#[cfg(all(target_os = "android", feature = "tun-tcp"))]
pub mod android_tun_runtime;
#[cfg(all(target_os = "android", feature = "tun-tcp"))]
pub use android_tun_runtime::AndroidSystemTunOptions;
#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
pub mod darwin_tun_runtime;
#[cfg(all(target_os = "macos", feature = "tun-tcp"))]
pub use darwin_tun_runtime::DarwinSystemTunOptions;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub mod freebsd_tun_runtime;
#[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
pub use freebsd_tun_runtime::FreeBsdSystemTunOptions;
#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ),
    feature = "experimental-vless-raw-async"
))]
pub mod transparent_inbound;
