// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! No packet device or host resolver is opened. A single-thread executor
//! distinguishes a completed rollback from merely requesting an actor stop.

use super::*;
use crate::config_driven_dns::{prepare_dns_plan, spawn_configured_network_with_platform};
use weneed_config_adapter::{
    CoreConfigPlan, TunHostPlatform, parse_native_config_json_for_platform,
};
use weneed_tun_tcp::MemoryPacketIo;

fn config() -> CoreConfigPlan {
    let input = serde_json::json!({
        "general": {"schema": {"major":1, "minor":0}},
        "inbound": [{
            "tag":"packet", "protocol":"tun", "settings":{
                "address":["192.0.2.1/24"], "mtu":1500,
                "dns":{"mode":"hijackOnly"}, "route":{"autoRoute":false}
            }
        }],
        "dns":{"resolvers":[{"tag":"hosts", "type":"hosts", "settings":{"entries":{}}}], "final":"hosts"},
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    parse_native_config_json_for_platform(&input.to_string(), None, TunHostPlatform::Linux)
        .expect("in-memory TUN and hosts resolver")
}

fn devices(
    authority: &NetworkAuthority,
    second_tun: Option<NativeTunPlan>,
) -> (Vec<PreparedDeviceInput>, Vec<MemoryPacketIo>) {
    let mut inputs = Vec::new();
    let mut peers = Vec::new();
    for (tun, max_requests) in [(None, 1), (second_tun, 0)] {
        let (backend, peer) = MemoryPacketIo::pair(1500, 8).expect("memory packet pair");
        peers.push(peer);
        inputs.push(PreparedDeviceInput {
            io: CorePacketIo {
                inner: OwnedPacketIo::new(Box::new(backend) as Box<dyn PacketIo>),
                stop: CoreStop::new(authority.clone()),
            },
            tun,
            runtime_ipv4_addresses: None,
            runtime_ipv6_addresses: None,
            runtime_mtu: Some(1500),
            tcp_config: TunTcpConfig::default(),
            udp_config: TunUdpConfig::default(),
            dns_config: TunDnsConfig {
                max_requests,
                ..TunDnsConfig::default()
            },
        });
    }
    (inputs, peers)
}

#[test]
fn prepared_owner_rejects_invalid_sibling_dns_before_stack_start() {
    let plan = config();
    let enforcer = crate::PolicyEnforcer::new(
        plan.connection_policy().clone(),
        Arc::new(weneed_platform_net::NtpClock::new(false)),
    );
    for tun in [None, plan.tun().cloned()] {
        let (mut inputs, _peers) = devices(&NetworkAuthority::default(), tun);
        let error = validate_prepared_tun_devices(&mut inputs, None, &enforcer, true)
            .expect_err("DNS-enabled preflight");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "invalid TUN DNS limits");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dns_constructor_error_joins_previously_spawned_stacks_before_return() {
    let plan = config();
    let dns = prepare_dns_plan(plan.dns()).expect("static DNS plan");
    let platform = crate::PlatformNetwork::default();
    let parts = spawn_configured_network_with_platform(&dns, platform.clone()).expect("DNS owner");
    let authority = platform.network_authority();
    let mut states = Vec::new();
    for tun in [None, plan.tun().cloned()] {
        let (inputs, mut peers) = devices(authority, tun);
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            spawn_tun_stacks(
                inputs,
                authority,
                None,
                0,
                Some(&parts.resolver),
                false,
                &ActiveTunSubnets::default(),
            ),
        )
        .await
        .expect("bounded DNS startup failure");
        let Err(error) = result else {
            panic!("invalid DNS configuration unexpectedly started");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "invalid TUN DNS limits");
        // Inspect both peers before yielding to any actor merely signalled by Drop.
        states.push(
            peers
                .iter_mut()
                .map(|peer| peer.try_recv().map_err(|e| e.kind()))
                .collect::<Vec<_>>(),
        );
    }
    parts.owner.finish().expect("join static DNS owner");
    assert_eq!(states, vec![vec![Err(io::ErrorKind::UnexpectedEof); 2]; 2]);
}
