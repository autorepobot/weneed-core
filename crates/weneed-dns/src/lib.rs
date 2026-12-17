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

//! Configuration-driven DNS resolution, `FakeIP` registry, EDNS/ECS, DDR,
//! DoH/DoT/DoQ/DoH3 clients, local/mDNS/DHCP/systemd-resolved integration,
//! and TUN DNS packet interception.

pub mod config_driven_dns;
pub mod configured_doh;
pub mod dns_edns;
pub mod dns_ttl;
pub mod doh_h1_wire;
pub mod h2_peer_settings;
pub mod hooks;
pub mod tls_stream;
pub mod tun_dns;

pub use config_driven_dns::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, ConfiguredNetworkOwnerFailure,
    ConfiguredNetworkReport, ConfiguredNetworkSpawnError, ConfiguredRealityTargetError,
    ConfiguredTcpDialer, PreparedDnsPlan, prepare_dns_plan,
};
pub use config_driven_dns::dhcp::set_process_dhcp_test_override;
pub use config_driven_dns::mdns::set_process_mdns_test_endpoint;
pub use hooks::{
    DnsAsyncStream, DnsDetourClient, DnsDetourPreparer, register_dns_detour_preparer,
};
#[cfg(feature = "udp-relay")]
pub use hooks::{DnsUdpDetourOpener, DnsUdpDetourSession, register_dns_udp_detour_opener};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub use hooks::{
    DnsQuicBackend, DnsQuicDial, DnsQuicFailure, DnsQuicPreparedEndpoint, DnsQuicRegistry,
    DnsQuicStreamReservation, DOQ_PROTOCOL_ERROR, register_dns_quic_backend,
};

pub(crate) use weneed_platform_net::{
    DnsQueryLogRecord, LocalDnsTestOverrides, LogRuntime, NetworkAdmissionError, NetworkAuthority,
    NetworkOwnerKind, PathLease, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    ResolverScope, connection_budget, platform_network, process_info,
};
#[cfg(test)]
pub(crate) use weneed_platform_net::{
    AllowAllSocketPolicy, NetworkInterfaceIdentity, NetworkPath, NetworkSourceSnapshot, PathId,
    PlatformAddressFamily, PlatformNetworkCoverage, PlatformNetworkReport, PlatformPolicyError,
    PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy, PlatformSocketRef,
    network_causal,
};
pub(crate) use weneed_tls_certs::{
    RawTlsConfigError, client_tls_verifier, ech_client, live_reload, raw_tls_config,
    tls_client_auth,
};

/// Maps a config-adapter domain strategy plan into routing-core's `FreedomStrategy`.
#[must_use]
pub const fn map_freedom_strategy(
    strategy: weneed_config_adapter::DomainStrategyPlan,
) -> weneed_routing_core::FreedomStrategy {
    use weneed_config_adapter::DomainStrategyPlan;
    use weneed_routing_core::FreedomStrategy;
    match strategy {
        DomainStrategyPlan::AsIs => FreedomStrategy::AsIs,
        DomainStrategyPlan::UseIp => FreedomStrategy::UseIp,
        DomainStrategyPlan::UseIpv4 => FreedomStrategy::UseIpv4,
        DomainStrategyPlan::UseIpv6 => FreedomStrategy::UseIpv6,
        DomainStrategyPlan::UseIpv4ThenIpv6 => FreedomStrategy::UseIpv4ThenIpv6,
        DomainStrategyPlan::UseIpv6ThenIpv4 => FreedomStrategy::UseIpv6ThenIpv4,
        DomainStrategyPlan::ForceIp => FreedomStrategy::ForceIp,
        DomainStrategyPlan::ForceIpv4 => FreedomStrategy::ForceIpv4,
        DomainStrategyPlan::ForceIpv6 => FreedomStrategy::ForceIpv6,
        DomainStrategyPlan::ForceIpv4ThenIpv6 => FreedomStrategy::ForceIpv4ThenIpv6,
        DomainStrategyPlan::ForceIpv6ThenIpv4 => FreedomStrategy::ForceIpv6ThenIpv4,
    }
}
