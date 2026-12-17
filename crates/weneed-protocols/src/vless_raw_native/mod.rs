// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepared raw/TCP outbound. It creates no runtime, ACK owner or replay loop.

mod carrier;
mod endpoint_setup;
mod exchange;
mod helpers;
#[cfg(feature = "transport-mkcp")]
mod mkcp_path;
mod physical;
#[cfg(test)]
mod pool_ownership_tests;
mod prepare;
mod protocol_plan;
mod security_plan;
mod session_begin;
mod shadowsocks;
#[cfg(feature = "udp-relay")]
mod shadowsocks_udp;
mod stream_security;
mod tls_client;
mod transport;
mod transport_dial;
mod trojan;
mod types;
mod udp;
mod vless;
mod vmess;
#[cfg(test)]
mod vmess_carrier_tests;
#[cfg(feature = "transport-xhttp")]
mod xhttp_dial;
#[cfg(feature = "transport-xhttp")]
mod xhttp_download;
#[cfg(feature = "transport-xhttp")]
mod xhttp_plan;

#[cfg(feature = "udp-relay")]
pub use helpers::VlessUdpIoReady;
pub use helpers::{
    RawTransportDialContext, VmessUdpIoReady, connect_detour_destination_transport_with_ctx,
    connect_detour_resolved_target_transport_with_ctx, connect_reality_client_io,
    connect_reality_client_io_candidates_with_ctx, connect_reality_destination_io,
    connect_reality_unix_io, connect_unix_transport_with_ctx, send_header,
};
pub use physical::PhysicalDial;
#[cfg(feature = "transport-xhttp")]
pub(crate) use protocol_plan::supports_xhttp_upload;
pub use stream_security::StreamSecurity;
pub use tls_client::{PreparedTlsClient, TlsHandshakeContext, TlsSessionMeta};
#[cfg(feature = "udp-relay")]
pub use types::NativeShadowsocksUdpReady;
#[cfg(feature = "udp-relay")]
pub use types::NativeTrojanUdpCarrierReady;
pub use types::{
    NativeVmessCarrier, PhysicalServer, RawEndpoint, RawEndpointPrepareContext, RawEndpointRuntime,
    VlessRawPrepareError, WsDomainResolutionMode,
};
#[cfg(feature = "transport-xhttp")]
pub use xhttp_download::{ReservedDownload, XhttpDownloadEndpoint};

#[cfg(all(test, feature = "transport-grpc"))]
mod grpc_authority_tests;

#[cfg(all(test, feature = "transport-xhttp"))]
mod xhttp_tls_pool_tests;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};
    use weneed_routing_core::{Destination, Host};
    use weneed_vless_wire::Address;

    use super::helpers::wire_destination;

    #[test]
    fn wire_destination_preserves_ipv6_addresses() {
        let ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let target = Destination::new(
            weneed_routing_core::Network::Tcp,
            Host::Ip(IpAddr::V6(ipv6)),
            443,
        );
        let wire = wire_destination(&target);
        assert_eq!(wire.port, 443);
        assert_eq!(wire.address, Address::Ipv6(ipv6));
    }
}
