// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise real route selection and direct sockets without starting a host interface.
use super::*;
use tokio::net::UdpSocket;
use weneed_config_adapter::{NativeTunUdpNatPlan, NativeTunUdpNatPolicy};
use weneed_protocols::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply, reserve_inbound_udp_nat_session,
};
use weneed_protocols::udp_hooks::UdpDispatchError;
use weneed_routing_core::{
    Destination, Host, InboundIdentity, InboundPrincipal, InboundProtocol, Network,
};

fn destination(address: SocketAddr) -> Destination {
    Destination::new(Network::Udp, Host::Ip(address.ip()), address.port())
}

async fn peer() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("local peer")
}

struct Session {
    budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    pool: Arc<AdaptiveUdpNatPool>,
    replies: tokio::sync::mpsc::Receiver<AdaptiveUdpReply>,
}

impl Session {
    fn open(
        rules: &serde_json::Value,
        mapping: NativeTunUdpNatPolicy,
        host: u32,
        local: usize,
        outbound: u32,
    ) -> (Self, Box<PreparedTunCore>) {
        let input = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}, "limits":{
                "maxUdpSessions":host,"maxOutboundConnections":outbound,
                "maxUdpDestinationsPerSession":2
            }},
            "inbound":[{"tag":"memory","protocol":"tun","settings":{
                "interfaceName":"control-only","stack":"weneed","mtu":1500,"address":["172.19.0.1/30"]
            }}],
            "dns":{"ipStrategy":"ipv4Only","resolvers":[{
                "tag":"only","type":"hosts","settings":{"entries":{
                    "a.test":["127.0.0.1"],"b.test":["127.0.0.1"],"shared.test":["127.0.0.1"]
                }}
            }],"final":"only"},
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"rules":rules,"final":"direct"}
        });
        let platform = if cfg!(windows) {
            TunHostPlatform::Windows
        } else {
            TunHostPlatform::Linux
        };
        let parsed = parse_native_config_json_for_platform(&input.to_string(), None, platform)
            .expect("configured direct routes");
        let core = PreparedTunCore::prepare(
            &parsed,
            NoDns,
            FirstAddress,
            direct_platform(),
            test_policy(),
            None,
        )
        .expect("prepare local dispatcher");
        let services = &core.bundle;
        let policy = NativeTunUdpNatPlan {
            mapping,
            max_sessions: Some(local),
            ..Default::default()
        };
        let permit =
            reserve_inbound_udp_nat_session(Some(&services.resource_budgets), "client", policy)
                .expect("initial session");
        let input = AdaptiveUdpNatConfig::new(
            services.udp.clone().expect("dispatcher"),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::new(InboundIdentity::new(
                "client",
                InboundProtocol::Socks,
            ))),
            Some(SocketAddr::from(([127, 0, 0, 1], 41516))),
            None,
            InboundPrincipal::default(),
            policy,
            CancellationToken::new(),
        )
        .with_session_permit(permit);
        let (pool, replies) = AdaptiveUdpNatPool::new(input);
        let budgets = Arc::clone(&services.resource_budgets);
        (
            Self {
                budgets,
                pool,
                replies,
            },
            Box::new(core),
        )
    }

    fn occupancy(&self, expected: u32) {
        let limits = &self.budgets;
        assert_eq!(limits.udp_sessions.occupied(), expected);
        assert_eq!(limits.inbound_udp_session_occupied("client"), expected);
    }

    async fn upload(&self, target: &Destination, byte: u8, service: &UdpSocket) -> SocketAddr {
        let result = self
            .pool
            .send_confirmed(target.clone(), vec![byte])
            .await
            .expect("upload");
        assert!(!result.blocked && !result.dropped, "{result:?}");
        let mut data = [0u8; 8];
        let (n, origin) = service.recv_from(&mut data).await.expect("delivery");
        assert_eq!(&data[..n], &[byte]);
        origin
    }

    async fn reply(
        &mut self,
        service: &UdpSocket,
        origin: SocketAddr,
        target: &Destination,
        byte: u8,
    ) {
        assert_eq!(service.send_to(&[byte], origin).await.expect("reply"), 1);
        let reply = self.replies.recv().await.expect("restored client address");
        assert_eq!((reply.source, reply.payload), (target.clone(), vec![byte]));
    }

    async fn close(self) {
        self.pool.close().await;
        self.occupancy(0);
        assert_eq!(self.budgets.outbound_sockets.occupied(), 0);
        assert_eq!(self.pool.active_direct_sockets(), 0);
        assert_eq!(self.pool.active_reader_tasks(), 0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    Distinct,
    Collision,
    OneHost,
    DistinctHosts,
    Strict,
    Connected,
}

async fn exercise(case: Case, host: u32, local: usize, reversed: bool) {
    let peers = [peer().await, peer().await];
    let mut target = peers
        .each_ref()
        .map(|s| s.local_addr().expect("bound service"));
    let mut action = serde_json::json!({"type":"route","outbound":"direct","udpTimeoutSecs":60});
    let mapping = match case {
        Case::OneHost | Case::DistinctHosts => {
            if case == Case::DistinctHosts {
                target[1].set_ip(Ipv4Addr::new(127, 0, 0, 2).into());
                action["overrideAddress"] = "127.0.0.1".into();
            }
            NativeTunUdpNatPolicy::AddressDependent
        }
        Case::Strict => NativeTunUdpNatPolicy::AddressAndPortDependent,
        _ => NativeTunUdpNatPolicy::EndpointIndependent,
    };
    if case == Case::Collision {
        action["overridePort"] = target[0].port().into();
    }
    if case == Case::Connected {
        action["udpConnect"] = true.into();
    }
    let rules = serde_json::json!([{"when":{"network":["udp"]},"action":action}]);
    let (mut session, _prepared) = Session::open(&rules, mapping, host, local, 2);
    let requests = target.map(destination);
    let [a, b] = if reversed { [1, 0] } else { [0, 1] };
    let server = |i: usize| &peers[if case == Case::Collision { 0 } else { i }];
    let shared = matches!(case, Case::Distinct | Case::OneHost);
    let refused = !shared && (host == 1 || local == 1);
    let first = session.upload(&requests[a], 1, server(a)).await;
    session.occupancy(1);
    if refused {
        let outcome = session
            .pool
            .send_confirmed(requests[b].clone(), vec![2])
            .await
            .expect("quota");
        assert!(outcome.blocked && outcome.dropped, "{case:?} {outcome:?}");
    } else {
        let second = session.upload(&requests[b], 2, server(b)).await;
        assert_eq!(first == second, shared);
        session.reply(server(b), second, &requests[b], 2).await;
    }
    assert_eq!(
        session.pool.effective_session_idle(),
        Some(Duration::from_secs(60))
    );
    session.occupancy(if shared || refused { 1 } else { 2 });
    assert_eq!(session.upload(&requests[a], 3, server(a)).await, first);
    session.reply(server(a), first, &requests[a], 1).await;
    session.reply(server(a), first, &requests[a], 3).await;
    assert_eq!(
        session.pool.stats_snapshot().filtered_drops,
        u64::from(refused)
    );
    session.close().await;
}

#[tokio::test]
async fn distinct_routes_and_strict_partitions_obey_both_limits_in_either_order() {
    for (case, host, local) in [
        (Case::Distinct, 1, 1),
        (Case::Collision, 1, 2),
        (Case::Collision, 2, 1),
        (Case::Collision, 2, 2),
        (Case::OneHost, 1, 1),
        (Case::DistinctHosts, 1, 1),
        (Case::DistinctHosts, 2, 2),
        (Case::Strict, 1, 1),
        (Case::Strict, 2, 2),
        (Case::Connected, 1, 1),
        (Case::Connected, 2, 2),
    ] {
        for reversed in [false, true] {
            tokio::time::timeout(
                Duration::from_secs(60),
                exercise(case, host, local, reversed),
            )
            .await
            .unwrap_or_else(|_| panic!("unfinished {case:?} {host}/{local} reverse={reversed}"));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Collision {
    Port,
    Dns,
    RewrittenName,
}

async fn socket_limit(collision: Collision) {
    let receiver = peer().await;
    let address = receiver.local_addr().expect("receiver");
    let other = peer().await;
    let (rules, targets, limit) = if collision == Collision::Port {
        let rules = serde_json::json!([{"when":{"network":["udp"]},"action":{
            "type":"route","outbound":"direct","overridePort":address.port()
        }}]);
        (
            rules,
            [
                destination(address),
                destination(other.local_addr().expect("other")),
            ],
            2,
        )
    } else {
        let names = ["a.test", "b.test"].map(|name| {
            let host = Host::Domain(DomainName::new(name).expect("domain"));
            Destination::new(Network::Udp, host, address.port())
        });
        if collision == Collision::Dns {
            (serde_json::json!([]), names, 1)
        } else {
            let rules = serde_json::json!([{"when":{"network":["udp"]},"action":{
                "type":"route","outbound":"direct","overrideAddress":"shared.test"
            }}]);
            (rules, names, 2)
        }
    };
    let (mut session, prepared) = Session::open(
        &rules,
        NativeTunUdpNatPolicy::EndpointIndependent,
        limit,
        usize::try_from(limit).expect("small limit"),
        1,
    );
    let resolver = prepared
        .bundle
        .resolution_backend
        .configured_slot()
        .expect("configured resolver");
    assert!(resolver.get().is_none());
    let (device, _application) = MemoryPacketIo::pair(1500, 16).expect("memory device");
    let core = prepared
        .start(device, TunTcpConfig::default())
        .await
        .expect("local DNS owner");
    assert!(resolver.get().is_some());
    let first = session.upload(&targets[0], 1, &receiver).await;
    let denied = session
        .pool
        .send_confirmed(targets[1].clone(), vec![2])
        .await;
    assert_eq!(
        denied,
        Err(UdpDispatchError::Platform(
            crate::PlatformNetworkError::OutboundSocketLimit
        ))
    );
    session.occupancy(1);
    let sockets = &session.budgets.outbound_sockets;
    assert_eq!(sockets.occupied(), 1);
    assert_eq!(session.upload(&targets[0], 3, &receiver).await, first);
    sockets.set_limit(2);
    let second = session.upload(&targets[1], 4, &receiver).await;
    assert_ne!(first, second);
    assert_eq!(sockets.occupied(), 2);
    session.occupancy(limit);
    session.reply(&receiver, second, &targets[1], 4).await;
    session.reply(&receiver, first, &targets[0], 1).await;
    session.reply(&receiver, first, &targets[0], 3).await;
    assert_eq!(session.pool.stats_snapshot().filtered_drops, 0);
    session.pool.evict_idle(Duration::ZERO).await;
    session.occupancy(1);
    assert_eq!(session.budgets.outbound_sockets.occupied(), 0);
    let fresh = session.upload(&targets[1], 5, &receiver).await;
    session.reply(&receiver, fresh, &targets[1], 5).await;
    session.close().await;
    assert!(core.stop().await.expect("DNS shutdown").cleanup_clean);
}

#[tokio::test]
async fn a_dns_collision_needs_a_socket_but_only_a_routed_collision_needs_another_session() {
    for collision in [Collision::Port, Collision::Dns, Collision::RewrittenName] {
        tokio::time::timeout(Duration::from_secs(60), socket_limit(collision))
            .await
            .unwrap_or_else(|_| panic!("socket admission {collision:?}"));
    }
}

#[tokio::test]
async fn a_denied_route_cannot_extend_an_existing_idle_deadline() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let one = peer().await;
        let two = peer().await;
        let first = destination(one.local_addr().expect("first"));
        let other = destination(two.local_addr().expect("second"));
        let rules = serde_json::json!([
            {"when":{"dstPort":[first.port()]},"action":{
                "type":"route","outbound":"direct","udpTimeoutSecs":60
            }},
            {"when":{"dstPort":[other.port()]},"action":{
                "type":"route","outbound":"direct","udpTimeoutSecs":0
            }}
        ]);
        let (mut session, _prepared) =
            Session::open(&rules, NativeTunUdpNatPolicy::EndpointIndependent, 1, 2, 2);
        let original = session.upload(&first, 1, &one).await;
        assert_eq!(
            session.pool.effective_session_idle(),
            Some(Duration::from_secs(60))
        );
        let denied = session
            .pool
            .send_confirmed(other.clone(), vec![2])
            .await
            .expect("logical denial");
        assert!(denied.blocked && denied.dropped);
        assert_eq!(
            session.pool.effective_session_idle(),
            Some(Duration::from_secs(60))
        );
        assert_eq!(session.pool.active_direct_sockets(), 1);
        session.occupancy(1);
        session.reply(&one, original, &first, 1).await;
        session.budgets.udp_sessions.set_limit(2);
        let admitted = session.upload(&other, 3, &two).await;
        assert_eq!(session.pool.effective_session_idle(), None);
        session.occupancy(2);
        assert_eq!(session.upload(&first, 4, &one).await, original);
        session.reply(&two, admitted, &other, 3).await;
        session.reply(&one, original, &first, 4).await;
        session.close().await;
    })
    .await
    .expect("direct idle policy");
}

#[path = "combined_ownership.rs"]
mod combined_ownership;

#[path = "post_bind.rs"]
mod post_bind;
