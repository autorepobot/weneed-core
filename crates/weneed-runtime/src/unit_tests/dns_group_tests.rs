// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Multiple consumers of the same immutable plan retain independent detour state.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DetourGroups, DomainName, ResolveQuery, Resolver};

use super::{
    permissive_platform, prepare_dns_plan_with_remote_and_quic,
    spawn_configured_network_with_platform,
};

#[path = "dns_detour_peer.rs"]
mod peer;
use peer::{Transport, responder};

#[test]
fn literal_dns_tcp_obeys_its_detour_without_a_dispatch_hub() {
    check_literal_endpoint(Transport::Tcp, false);
}

#[test]
fn literal_dns_h2_obeys_its_detour_without_a_dispatch_hub() {
    check_literal_endpoint(Transport::H2, false);
}

#[test]
fn literal_dns_tcp_follows_the_live_core_selection() {
    check_literal_endpoint(Transport::Tcp, true);
}

#[test]
fn literal_dns_h2_follows_the_live_core_selection() {
    check_literal_endpoint(Transport::H2, true);
}

fn check_literal_endpoint(transport: Transport, live: bool) {
    let (kind, settings) = match transport {
        Transport::Tcp => ("tcp", json!({})),
        Transport::H2 => ("http", json!({"httpVersion":"h2c"})),
    };
    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();
    let inbound = crate::test_ports::reserve_v4_tcp().expect("inbound reservation");
    let inbound_port = inbound.local_addr().expect("inbound address").port();
    let a = Ipv4Addr::new(198, 51, 100, 11);
    let b = Ipv4Addr::new(198, 51, 100, 22);
    let (origin, direct) = responder(Ipv4Addr::new(198, 51, 100, 33), None, transport);
    let (addr_a, proxy_a) = responder(a, Some(origin.to_string()), transport);
    let (addr_b, proxy_b) = responder(b, Some(origin.to_string()), transport);
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound":[{"tag":"input","protocol":"dns","listen":{"address":"127.0.0.1","port":inbound_port,"networks":["tcp"]}}],
        "outbound": [
            {"tag":"a","protocol":"http","server":{"address":"127.0.0.1","port":addr_a.port()}},
            {"tag":"b","protocol":"http","server":{"address":"127.0.0.1","port":addr_b.port()}},
            {"tag":"path","group":"selector","settings":{"members":["a","b"],"default":"a"}}
        ],
        "dns":{"resolvers":[{
            "tag":"upstream","type":kind,"settings":settings,"server":{"address":"127.0.0.1","port":origin.port()},
            "dial":{"detour":"path"}
        }],"final":"upstream"},
        "route":{"final":"path"}
    });
    let config = parse_native_config_json(&cfg.to_string()).expect("literal DNS target");
    let answers = if live {
        live_answers(config, inbound)
    } else {
        standalone_answers(&config)
    };
    let origin_seen = direct
        .finish()
        .expect("join direct")
        .expect("direct queries");
    let a_seen = proxy_a
        .finish()
        .expect("join A")
        .expect("queries through A");
    let b_seen = proxy_b
        .finish()
        .expect("join B")
        .expect("queries through B");
    assert_eq!(
        origin_seen,
        (0, 0),
        "literal target bypassed the selected detour"
    );
    assert_eq!(answers, [IpAddr::V4(a), IpAddr::V4(a), IpAddr::V4(b)]);
    assert_eq!(
        a_seen,
        (1, 2),
        "reuse the first route until the selector changes"
    );
    assert_eq!(b_seen, (1, 1));
}

fn standalone_answers(config: &weneed_config_adapter::CoreConfigPlan) -> [IpAddr; 3] {
    let groups = crate::OutboundGroupRegistry::for_plan(config).expect("detour group");
    let platform = permissive_platform();
    let mut prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic())
        .expect("literal resolver");
    prepared
        .attach_remote_dispatcher_for_config(config, &platform, None, Some(groups.clone()))
        .expect("prepare literal detour");
    let parts = spawn_configured_network_with_platform(&prepared, platform).expect("DNS owner");
    let lookup = |name| {
        parts.resolver.lookup(
            &DomainName::new(name).expect("query name"),
            ResolveQuery::IPV4,
        )
    };
    let first = lookup("first.test");
    let repeated = lookup("second.test");
    assert_eq!(groups.select_member("path", "b"), Ok(true));
    let switched = lookup("third.test");
    parts.owner.finish().expect("join literal DNS");
    [first, repeated, switched].map(|result| {
        let addresses = result.expect("standalone answer");
        assert_eq!(addresses.len(), 1);
        addresses[0]
    })
}

fn live_answers(
    config: weneed_config_adapter::CoreConfigPlan,
    listener: std::net::TcpListener,
) -> [IpAddr; 3] {
    use crate::loopback::{BOUND, core_policy};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let prepared = crate::ConfiguredCoreInstanceBuilder::new(
        config,
        weneed_routing_core::FirstAddress,
        permissive_platform(),
        core_policy(),
    )
    .prepare()
    .expect("prepare DNS application");
    let address = listener.local_addr().expect("TCP address");
    drop(listener);
    let host = prepared.start().expect("start DNS application");
    let mut socket = TcpStream::connect_timeout(&address, BOUND).expect("DNS frontend");
    socket.set_read_timeout(Some(BOUND)).expect("read deadline");
    socket
        .set_write_timeout(Some(BOUND))
        .expect("write deadline");
    let answers = [1_u8, 2, 3].map(|id| {
        if id == 3 {
            assert_eq!(host.control().select_outbound_group("path", "b"), Ok(true));
        }
        let packet = [
            0,
            id,
            1,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            b'a' + id,
            4,
            b't',
            b'e',
            b's',
            b't',
            0,
            0,
            1,
            0,
            1,
        ];
        let len = u16::try_from(packet.len()).expect("short query");
        socket.write_all(&len.to_be_bytes()).expect("send length");
        socket.write_all(&packet).expect("send query");
        let mut size = [0; 2];
        socket.read_exact(&mut size).expect("reply length");
        let mut reply = vec![0; usize::from(u16::from_be_bytes(size))];
        socket.read_exact(&mut reply).expect("reply");
        assert!(reply.len() >= 28, "short DNS response {reply:?}");
        assert_eq!(reply[0..2], [0, id]);
        assert_eq!(reply[3] & 0xf, 0, "failure {reply:?}");
        assert_eq!(reply[6..8], [0, 1]);
        let ip: [u8; 4] = reply[reply.len() - 4..].try_into().expect("A address");
        IpAddr::V4(Ipv4Addr::from(ip))
    });
    drop(socket);
    let report = host.shutdown().expect("join DNS application");
    assert!(report.is_clean(), "{report:?}");
    answers
}

#[test]
fn dns_tcp_detour_full_config_isolates_shared_plans() {
    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();
    let inbound = crate::test_ports::reserve_v4_tcp().expect("inbound reservation");
    let inbound_port = inbound.local_addr().expect("inbound address").port();
    let a = Ipv4Addr::new(198, 51, 100, 11);
    let b = Ipv4Addr::new(198, 51, 100, 22);
    let (addr_a, proxy_a) = responder(a, Some("dns-via-group.test:53".into()), Transport::Tcp);
    let (addr_b, proxy_b) = responder(b, Some("dns-via-group.test:53".into()), Transport::Tcp);
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": inbound_port}, "settings": {"udpRelay": false}}],
        "outbound": [
            {"tag": "proxy-a", "protocol": "http", "server": {"address": addr_a.ip().to_string(), "port": addr_a.port()}},
            {"tag": "proxy-b", "protocol": "http", "server": {"address": addr_b.ip().to_string(), "port": addr_b.port()}},
            {"tag": "dns-grp", "group": "selector", "settings": {"members": ["proxy-a", "proxy-b"], "default": "proxy-a"}},
            {"tag": "checked", "group": "fallback", "settings": {
                "members": ["proxy-a", "proxy-b"], "healthCheck": {"maxFailedTimes": 1}
            }}
        ],
        "dns": {
            "resolvers": [{
                "tag": "detour-tcp",
                "type": "tcp",
                "server": {"address": "dns-via-group.test", "port": 53},
                "dial": {"detour": "dns-grp"}
            }],
            "final": "detour-tcp"
        },
        "route": {"final": "dns-grp"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("two DNS owners");
    let platform = permissive_platform();
    // Two independent owners prepare from the same immutable plan. Health
    // preparation in the first must never publish its choices to the second.
    let first = Arc::new(crate::OutboundGroupRegistry::from_config(&plan));
    assert!(first.needs_health_check());
    first
        .select_member("dns-grp", "proxy-b")
        .expect("first owner selects B");
    let mut earlier =
        prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).expect("first DNS plan");
    earlier
        .attach_remote_dispatcher_for_config(&plan, &platform, None, Some(first.clone()))
        .expect("bind first DNS");
    let earlier = spawn_configured_network_with_platform(&earlier, platform.clone())
        .expect("start first DNS");
    let _checks = crate::outbound_group::PreparedHealthCheck::from_config(
        &plan,
        crate::outbound_group::HealthCheckConfigInputs {
            registry: Arc::clone(&first),
            platform: &platform,
            live_reload: None,
            raw_endpoints: &std::collections::BTreeMap::new(),
            resolution_backend: None,
            fallback_resolver: None,
            dns_slot: None,
        },
    );
    let groups = Arc::new(crate::OutboundGroupRegistry::from_config(&plan));
    let mut prepared =
        prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).expect("second DNS plan");
    prepared
        .attach_remote_dispatcher_for_config(&plan, &platform, None, None)
        .expect("prepare second DNS");
    // Only an explicit binding may activate the second plan.
    assert!(matches!(
        spawn_configured_network_with_platform(&prepared, platform.clone()),
        Err(crate::ConfiguredNetworkSpawnError::DetourUnavailable)
    ));
    assert!(matches!(
        prepared.bind_detour_groups(None),
        Err(crate::ConfigDrivenDnsCapabilityError::DetourGroup(
            weneed_routing_core::DetourGroupError::Missing
        ))
    ));
    prepared
        .bind_detour_groups(Some(groups.clone()))
        .expect("late DNS binding");
    prepared
        .clone()
        .bind_detour_groups(Some(groups.clone()))
        .expect("repeat owner binding");
    assert!(matches!(
        prepared.bind_detour_groups(Some(first.clone())),
        Err(crate::ConfigDrivenDnsCapabilityError::DetourGroup(
            weneed_routing_core::DetourGroupError::AlreadyBound
        ))
    ));

    // A failed replacement must not publish a partial map or discard the prior binding.
    assert!(matches!(
        prepared.attach_remote_dispatcher(&[], None),
        Err(crate::ConfigDrivenDnsCapabilityError::DetourUnavailable)
    ));
    let parts =
        spawn_configured_network_with_platform(&prepared, platform).expect("second DNS owner");

    let dom1 = DomainName::new("group-first.test").expect("first domain");
    let ips1 = parts.resolver.lookup(&dom1, ResolveQuery::IPV4);
    groups
        .select_member("dns-grp", "proxy-b")
        .expect("second owner selects B");
    let dom2 = DomainName::new("group-second.test").expect("second domain");
    let ips2 = parts.resolver.lookup(&dom2, ResolveQuery::IPV4);
    groups
        .select_member("dns-grp", "proxy-a")
        .expect("second owner returns to A");
    parts.owner.finish().expect("stop second DNS");
    let retained = earlier.resolver.lookup(&dom1, ResolveQuery::IPV4);
    earlier.owner.finish().expect("stop first DNS");
    let count_a = proxy_a.finish().expect("join proxy A").expect("serve A");
    let count_b = proxy_b.finish().expect("join proxy B").expect("serve B");
    assert_eq!(
        ips1.expect("second owner initial lookup"),
        vec![IpAddr::V4(a)]
    );
    assert_eq!(
        ips2.expect("second owner after selection"),
        vec![IpAddr::V4(b)]
    );
    assert_eq!(
        retained.expect("first owner after second stopped"),
        vec![IpAddr::V4(b)]
    );
    assert_eq!((count_a, count_b), ((1, 1), (2, 2)));
}

#[test]
fn dns_tcp_detour_full_config_tracks_only_chains_using_groups() {
    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();
    let input = crate::test_ports::reserve_v4_tcp().expect("inbound reservation");
    let server = crate::test_ports::reserve_v4_tcp().expect("server reservation");
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{
            "address":"127.0.0.1","port":input.local_addr().expect("input address").port()
        },"settings":{"udpRelay":false}}],
        "outbound":[
            {"tag":"a","protocol":"direct"},
            {"tag":"b","protocol":"direct"},
            {"tag":"group","group":"selector","settings":{"members":["a","b"],"default":"a"}},
            {"tag":"proxy","protocol":"http","server":{
                "address":"127.0.0.1","port":server.local_addr().expect("proxy address").port()
            },"dial":{"detour":"group"}}
        ],
        "route":{"final":"proxy"}
    });
    let config = parse_native_config_json(&doc.to_string()).expect("nested detour");
    let preparer = weneed_dns::hooks::dns_detour_preparer().expect("DNS runtime");
    let mut dependency = DetourGroups::default();
    let routes = preparer
        .prepare_dns_detours_full(
            &config,
            vec![0, 3],
            &permissive_platform(),
            None,
            &mut dependency,
        )
        .expect("prepare plain and nested clients");
    assert!(!dependency.is_ready());
    let owner = crate::OutboundGroupRegistry::for_plan(&config).expect("selector");
    assert!(!owner.needs_health_check());
    dependency
        .bind(Some(owner.clone()))
        .expect("bind nested group");
    assert_eq!(routes[&0].selection_epoch(), 0);
    let before = routes[&3].selection_epoch();
    assert_ne!(before, 0);
    assert_eq!(owner.select_member("group", "b"), Ok(true));
    assert_ne!(routes[&3].selection_epoch(), before);
    assert_eq!(routes[&3].selection_epoch(), owner.selection_epoch());
    assert_eq!(routes[&0].selection_epoch(), 0);
    let weak = Arc::downgrade(&owner);
    drop((owner, dependency));
    assert!(
        weak.upgrade().is_some(),
        "live nested clients lost their owner"
    );
    drop(routes);
    assert!(
        weak.upgrade().is_none(),
        "nested detour leaked the registry"
    );
}
