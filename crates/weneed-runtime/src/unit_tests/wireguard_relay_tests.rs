// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::Ipv4Addr;
use std::sync::Arc;

use base64ct::{Base64, Encoding};
use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use super::{
    CancellationToken, Endpoint, NoDns, IcmpEchoRequest, UdpDispatchError, open_result, platform,
    target,
};
use crate::ConfiguredCoreInstanceBuilder;
use crate::loopback::{BOUND, core_policy};
use crate::raw_native::RawNativeEndpoint;

#[tokio::test]
async fn wireguard_icmp_and_udp_are_independent_in_the_tun_dispatcher() {
    for (udp, icmp) in [(false, true), (true, false), (true, true), (false, false)] {
        let doc = json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"in","protocol":"socks","listen":{
                "address":"127.0.0.1","port":crate::test_ports::free_v4_tcp_port()}}],
            "outbound":[],
            "endpoints":[{"tag":"wg","type":"wireguard","settings":{
                "privateKey":Base64::encode_string(&[0x11;32]),"address":["10.72.0.1/32"],
                "tcpRelay":true,"udpRelay":udp,"icmpRelay":icmp,
                "peers":[{"publicKey":Base64::encode_string(&[0x22;32]),
                    "endpoint":{"address":"127.0.0.1","port":crate::test_ports::free_v4_udp_port()},
                    "allowedIps":["0.0.0.0/0"]}]
            }}],
            "route":{"final":"wg"}
        });
        let plan = parse_native_config_json(&doc.to_string()).expect("valid WireGuard switches");
        let bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
            &plan,
            NoDns,
            FirstAddress,
            platform(),
            core_policy(),
            None,
            None,
        )
        .expect("prepare TUN dispatch");
        let runtime = bundle.wireguard_endpoints.get("wg").expect("prepared peer");
        let outbound = &plan.outbounds()[0];
        let raw = RawNativeEndpoint::wireguard(outbound, Arc::clone(runtime));
        let endpoint = Endpoint::prepare(outbound, Some(&raw));
        assert_eq!(!matches!(endpoint, Endpoint::Unsupported), udp || icmp);
        assert_eq!(endpoint.multi_target_candidate(), udp);
        if !udp {
            let result = open_result(&bundle, target()).await;
            assert!(
                matches!(result, Err(UdpDispatchError::Selected { index: 0, error })
                if matches!(*error, UdpDispatchError::Unsupported))
            );
        }
    }
}

fn key_pair(seed: u8) -> (String, String) {
    let key = [seed; 32];
    let public = crate::wireguard::WgSecretKey::from_raw_bytes(key)
        .expect("loopback key")
        .public_key()
        .expect("loopback public key");
    (Base64::encode_string(&key), Base64::encode_string(&public))
}

#[tokio::test]
async fn tun_echo_reaches_wireguard_with_application_udp_disabled() {
    let (server_key, server_public) = key_pair(37);
    let (client_key, client_public) = key_pair(17);
    let port = crate::test_ports::free_v4_udp_port();
    let general = json!({"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}});
    let server = json!({
        "general":general,
        "endpoints":[{"tag":"peer","type":"wireguard","settings":{
            "privateKey":server_key,"address":["10.44.0.2/24"],"acceptInbound":true,
            "listen":{"address":"127.0.0.1","port":port},"icmpRelay":true,
            "peers":[{"publicKey":client_public,"allowedIps":["10.44.0.1/32"]}]
        }}],
        "outbound":[{"tag":"local","protocol":"direct"}],"route":{"final":"local"}
    });
    let client = json!({
        "general":general,
        "inbound":[{"tag":"in","protocol":"socks","listen":{
            "address":"127.0.0.1","port":crate::test_ports::free_v4_tcp_port()}}],
        "outbound":[],
        "endpoints":[{"tag":"wg","type":"wireguard","settings":{
            "privateKey":client_key,"address":["10.44.0.1/24"],"udpRelay":false,"icmpRelay":true,
            "peers":[{"publicKey":server_public,"endpoint":{"address":"127.0.0.1","port":port},
                "allowedIps":["10.44.0.2/32"]}]
        }}],"route":{"final":"wg"}
    });
    let server = parse_native_config_json(&server.to_string()).expect("echo server");
    let client = parse_native_config_json(&client.to_string()).expect("echo client");
    let bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &client,
        NoDns,
        FirstAddress,
        platform(),
        core_policy(),
        None,
        None,
    )
    .expect("prepare TUN dispatch");
    let peer = ConfiguredCoreInstanceBuilder::new(server, FirstAddress, platform(), core_policy())
        .prepare()
        .expect("prepare echo peer")
        .start()
        .expect("start echo peer");
    let dispatcher = bundle.udp.as_ref().expect("TUN dispatcher");
    let payload = b"tunnel-echo";
    let result = dispatcher
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: None,
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: Ipv4Addr::new(10, 44, 0, 2).into(),
                identifier: 39,
                sequence: 1,
                payload: payload.to_vec(),
                timeout: BOUND,
                explicit_outbound: None,
                dscp: None,
            },
            &CancellationToken::new(),
        )
        .await;
    bundle
        .wireguard_endpoints
        .get("wg")
        .expect("client endpoint")
        .stop_and_drain(BOUND)
        .await;
    let report = peer.shutdown().expect("stop echo peer");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(
        result.expect("forward echo").as_deref(),
        Some(payload.as_slice())
    );
}
