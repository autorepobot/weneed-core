// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the plan and owner boundaries with synthetic DNS data only.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::ResolveQuery;

use super::{Client, NativeLookupCall};
use crate::config_driven_dns::{
    FrontendCname, LookupFailure, LookupOutcome, LookupRoute, OwnerState, PreparedDnsPlan,
    PreparedDnsTransport, prepare_dns_plan_with_remote_and_quic,
};

mod host_network_reads;

const BOUND: Duration = Duration::from_secs(15);

fn prepare(dns: &Value) -> PreparedDnsPlan {
    let document = json!({
        "general": {"schema":{"major":1,"minor":0}},
        "inbound": [{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":10902},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound": [{"tag":"direct","protocol":"direct"}],
        "dns": dns, "route":{"final":"direct"}
    });
    let plan = parse_native_config_json(&document.to_string()).expect("valid local fixture plan");
    prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).expect("prepare DNS endpoints")
}

fn local_owner(plan: PreparedDnsPlan) -> OwnerState {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .expect("synthetic network snapshot");
    let platform = crate::PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority);
    OwnerState::with_doh_pool(
        plan,
        Arc::default(),
        None,
        platform,
        CancellationToken::new(),
    )
}

fn rotating_plan() -> PreparedDnsPlan {
    prepare(&json!({
        "resolvers":[
            {"tag":"first","type":"hosts","settings":{"ttlSecs":43,"entries":{
                "name.example":"first.example","first.example":"192.0.2.1"}}},
            {"tag":"second","type":"hosts","settings":{"ttlSecs":47,"entries":{
                "name.example":"192.0.2.2"}}},
            {"tag":"rotate","type":"group","settings":{"strategy":"roundRobin","members":["first","second"]}}
        ], "final":"rotate"
    }))
}

async fn lookup(
    owner: &OwnerState,
    domain: &str,
    deadline: Instant,
    cancelled: bool,
) -> LookupOutcome {
    let (_tx, cancellation) = watch::channel(cancelled);
    let prepared = owner.plan.native.as_deref().expect("native resolver");
    owner
        .lookup_native(
            prepared,
            NativeLookupCall {
                domain,
                query: ResolveQuery::IPV4,
                route: LookupRoute::default(),
                deadline,
                resolver_scope: None,
                cancellation,
            },
        )
        .await
}

#[test]
fn non_network_resolvers_do_not_consume_transport_or_cache_stamp_slots() {
    let plan = prepare(&json!({
        "resolvers":[
            {"tag":"first","type":"hosts","settings":{"entries":{"name.example":"192.0.2.1"}}},
            {"tag":"datagram","type":"udp","server":{"address":"127.0.0.1","port":11053},"retries":1},
            {"tag":"other","type":"hosts","settings":{"entries":{"other.example":"192.0.2.2"}}},
            {"tag":"stream","type":"tcp","server":{"address":"127.0.0.1","port":11054},"retries":2},
            {"tag":"choose","type":"group","settings":{"members":["datagram","stream"]}}
        ],"final":"first"
    }));
    let native = plan.native.as_deref().expect("native plan");
    let transports: Vec<_> = plan
        .servers
        .iter()
        .map(|s| (s.policy_id, s.transport, s.retries))
        .collect();
    assert_eq!(
        transports,
        [
            (0, PreparedDnsTransport::Classic, 1),
            (1, PreparedDnsTransport::TcpLocal, 2)
        ]
    );
    assert_eq!(native.persistent_resolvers(&plan.servers).len(), 2);
    let owner = local_owner(plan);
    assert!(matches!(
        &*owner.native_clients,
        [None, Some(Client::Tcp(_))]
    ));
}

#[tokio::test]
async fn group_cursor_and_alias_hops_belong_to_different_scopes() {
    let plan = rotating_plan();
    let first = local_owner(plan.clone());
    let second = local_owner(plan);
    for (owner, last) in [(&first, 1), (&first, 2), (&second, 1), (&first, 1)] {
        let outcome = lookup(owner, "name.example", Instant::now() + BOUND, false).await;
        assert_eq!(outcome.result, Ok(vec![IpAddr::from([192, 0, 2, last])]));
        let aliases = outcome.metadata.cnames;
        if last == 1 {
            assert_eq!(aliases.len(), 1);
            assert_eq!(aliases[0].target, "first.example");
            assert_eq!(aliases[0].ttl, 43);
        } else {
            assert_eq!(aliases, Vec::<FrontendCname>::new());
        }
    }
}

#[tokio::test]
async fn cancelled_or_expired_group_never_advances_the_owner_cursor() {
    let owner = local_owner(rotating_plan());
    let now = Instant::now();
    assert_eq!(
        lookup(&owner, "name.example", now, true).await.result,
        Err(LookupFailure::Cancelled)
    );
    assert_eq!(
        lookup(&owner, "name.example", now, false).await.result,
        Err(LookupFailure::DeadlineExceeded)
    );
    assert_eq!(
        lookup(&owner, "name.example", Instant::now() + BOUND, false)
            .await
            .result,
        Ok(vec![IpAddr::from([192, 0, 2, 1])])
    );
}

async fn serve(socket: &UdpSocket, codes: &[u8]) -> io::Result<()> {
    let mut data = [0_u8; 2048];
    let question = b"\x05retry\x07example\x00\x00\x01\x00\x01";
    for &code in codes {
        let (amount, origin) = socket.recv_from(&mut data).await?;
        assert!(origin.ip().is_loopback());
        let packet = &data[..amount];
        assert!(
            packet.len() >= 12 + question.len(),
            "short request: {packet:?}"
        );
        assert!(packet[12..12 + question.len()].eq_ignore_ascii_case(question));
        let mut answer = packet[..12 + question.len()].to_vec();
        answer[2..4].copy_from_slice(&(0x8180_u16 | u16::from(code)).to_be_bytes());
        answer[6..8].copy_from_slice(&u16::from(code == 0).to_be_bytes());
        answer[8..12].fill(0);
        if code == 0 {
            answer.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 45, 0, 4, 192, 0, 2, 8]);
        }
        assert_eq!(socket.send_to(&answer, origin).await?, answer.len());
    }
    Ok(())
}

#[tokio::test]
async fn endpoint_retries_precede_group_fallback_and_nxdomain_stops() -> io::Result<()> {
    for (codes, expected, fallbacks) in [
        (&[2, 0][..], Ok(vec![IpAddr::from([192, 0, 2, 8])]), 0),
        (&[2, 2][..], Ok(vec![IpAddr::from([192, 0, 2, 9])]), 1),
        (&[3][..], Err(LookupFailure::ResponseCode(3)), 0),
    ] {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = socket.local_addr()?.port();
        let owner = local_owner(prepare(&json!({
            "resolvers":[
                {"tag":"udp","type":"udp","server":{"address":"127.0.0.1","port":port},"retries":1,"disableCache":true},
                {"tag":"hosts","type":"hosts","settings":{"entries":{"retry.example":"192.0.2.9"}}},
                {"tag":"ordered","type":"group","settings":{"members":["udp","hosts"],"strategy":"fallback"}}
            ],"final":"ordered"
        })));
        let (outcome, replied) = tokio::time::timeout(BOUND, async {
            tokio::join!(
                lookup(&owner, "retry.example", Instant::now() + BOUND, false),
                serve(&socket, codes)
            )
        })
        .await
        .expect("DNS endpoint did not complete the requested exchange");
        replied?;
        assert_eq!(outcome.result, expected, "response sequence {codes:?}");
        let summary = owner.counters.snapshot();
        assert_eq!(summary.server_attempts, 1);
        assert_eq!(summary.policy_fallbacks, fallbacks);
    }
    Ok(())
}
