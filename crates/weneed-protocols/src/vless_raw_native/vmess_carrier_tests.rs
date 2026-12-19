// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Coverage, preparation and clock behavior of the same `VMess` carrier used by the dispatcher.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_vmess_wire::{
    Address, AuthIdDecipher, AuthIdDecodeOutcome, Command, Destination, Security, cmd_key,
};

use super::types::{NativeVmessCarrier, RawProtocolRuntime};
use super::{
    RawEndpoint, RawEndpointPrepareContext, RawEndpointRuntime, VlessRawPrepareError,
    WsDomainResolutionMode,
};
use crate::vless_raw_state::RawCounters;
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError,
    PlatformNetworkPurpose, PlatformNetworkReport,
};

struct NoDns;

impl Resolver for NoDns {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("VMess prepare must not perform DNS")
    }
}

fn outbound() -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
            "outbound":[{
                "protocol":"vmess","tag":"proxy",
                "server":{"address":"node.invalid","port":443},
                "settings":{
                    "uuid":"00112233-4455-6677-8899-aabbccddeeff",
                    "cipher":"chacha20-poly1305"
                },
                "transport":{"type":"tcp"},
                "security":{"type":"none"}
            }],
            "route":{"final":"proxy"}
        }"#,
    )
    .expect("valid native VMess plan")
}

fn platform(coverage: PlatformNetworkCoverage) -> PlatformNetwork {
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn prepare(
    network: PlatformNetwork,
    clock: Option<&Arc<weneed_platform_net::ntp_clock::NtpClock>>,
) -> Result<RawEndpoint, VlessRawPrepareError> {
    RawEndpoint::prepare(
        &outbound().outbounds()[0],
        RawEndpointPrepareContext {
            platform: network,
            download_platform: None,
            client: None,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: Some(crate::server_resolution::ServerResolutionBackend::legacy(
                Arc::new(NoDns),
            )),
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: clock.map(RawEndpointRuntime::new),
        },
    )
}

fn carrier(endpoint: &RawEndpoint) -> &NativeVmessCarrier {
    let RawProtocolRuntime::Vmess(client) = &endpoint.protocol else {
        panic!("VMess plan must build a VMess carrier")
    };
    client
}

#[test]
fn prepare_has_no_dns_socket_or_session_randomness_side_effects() {
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp);
    assert!(!coverage.supports(PlatformNetworkPurpose::VlessRawTcp));
    let network = platform(coverage);
    let endpoint = prepare(network.clone(), None).expect("VMess coverage");
    assert_eq!(endpoint.protocol_label(), "vmess");
    assert_eq!(carrier(&endpoint).security, Security::ChaCha20Poly1305);
    assert_eq!(network.report(), PlatformNetworkReport::default());
}

#[test]
fn vless_coverage_does_not_implicitly_cover_vmess() {
    let network =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp));
    let error = prepare(network.clone(), None)
        .err()
        .expect("VLESS-only coverage must reject VMess");
    assert_eq!(
        error,
        VlessRawPrepareError::Platform(PlatformNetworkError::UnsupportedPurpose {
            purpose: PlatformNetworkPurpose::VmessRawTcp,
        })
    );
    assert_eq!(network.report(), PlatformNetworkReport::default());
}

fn auth_id(endpoint: &RawEndpoint, command: Command, port: u16) -> [u8; 16] {
    let destination = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), port);
    let (header, _, _) = carrier(endpoint)
        .session(command, Some(&destination), endpoint.now_unix_secs())
        .expect("valid VMess client session")
        .into_parts();
    header[..16].try_into().expect("VMess AuthID prefix")
}

fn check_clock(command: Command, port: u16) {
    let network =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp));
    let clock = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(true));
    let host_ms = weneed_platform_net::ntp_clock::system_now_unix_ms();
    clock.apply_sample(7_200_000, host_ms, 4);
    let endpoint =
        prepare(network.clone(), Some(&clock)).expect("VMess endpoint with runtime clock");
    let adjusted = auth_id(&endpoint, command, port);
    let decipher = AuthIdDecipher::from_cmd_key(&cmd_key(&carrier(&endpoint).uuid));
    let shifted_now = clock.now_unix_ms().div_euclid(1000);
    let local_now = host_ms.div_euclid(1000);
    assert!(matches!(
        decipher.decode(&adjusted, shifted_now, 120),
        AuthIdDecodeOutcome::Matched { timestamp, .. } if timestamp.abs_diff(shifted_now) <= 5
    ));
    assert!(matches!(
        decipher.decode(&adjusted, local_now, 120),
        AuthIdDecodeOutcome::TimestampOutOfWindow { .. }
    ));
    let standalone = prepare(network, None).expect("standalone VMess endpoint");
    let fallback = auth_id(&standalone, command, port);
    assert!(matches!(
        decipher.decode(&fallback, local_now, 120),
        AuthIdDecodeOutcome::Matched { timestamp, .. } if timestamp.abs_diff(local_now) <= 5
    ));
}

#[test]
fn vmess_raw_client_session_honors_ntp_clock_offset() {
    check_clock(Command::Tcp, 443);
}

#[test]
fn tun_udp_vmess_request_honors_ntp_clock_offset() {
    check_clock(Command::Udp, 53);
}
