// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_vless_wire::{Address, Destination};

use crate::unscoped_server_dialer::UnscopedServerDialer;
use crate::plain_vless_tcp::{
    EstablishTarget, PlainVlessTcpServiceError, VlessTcpService, is_network_cancellation,
};
use crate::server_network::ServerNetwork;
use crate::server_resolution::ServerResolutionBackend;
use crate::{
    AllowAllSocketPolicy, NetworkAdmissionError, NetworkAuthority, NetworkPath,
    NetworkSourceSnapshot, PathId, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError,
    PlatformNetworkPurpose,
};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WAIT: Duration = Duration::from_secs(2);

fn snapshot(
    sequence: u64,
    default: u64,
    retain_first: bool,
    dns_view: u64,
) -> NetworkSourceSnapshot {
    let mut paths = vec![NetworkPath::new(PathId(2), Some(LOOPBACK.into()))];
    if retain_first {
        paths.push(NetworkPath::new(PathId(1), Some(LOOPBACK.into())));
    }
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths,
        resolver_view: dns_view,
    }
}

#[derive(Clone)]
struct RouteResolver {
    authority: NetworkAuthority,
    advance_during_lookup: Arc<AtomicBool>,
}

impl Resolver for RouteResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(domain.as_str(), "udp-target.test");
        if self.advance_during_lookup.swap(false, Ordering::AcqRel) {
            let update = self
                .authority
                .apply_snapshot(snapshot(2, 1, true, 2))
                .unwrap();
            assert!(update.accepted);
        }
        Ok(vec![LOOPBACK.into()])
    }
}

struct Fixture {
    authority: NetworkAuthority,
    platform: PlatformNetwork,
    service: VlessTcpService<RouteResolver, UnscopedServerDialer, FirstAddress>,
}

impl Fixture {
    fn new(advance_during_lookup: bool) -> Self {
        let authority = NetworkAuthority::from_snapshot(snapshot(1, 1, true, 1)).unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomUdp),
        )
        .with_network_authority(authority.clone());
        let resolver = RouteResolver {
            authority: authority.clone(),
            advance_during_lookup: Arc::new(AtomicBool::new(advance_during_lookup)),
        };
        let network = Arc::new(ServerNetwork::new(
            ServerResolutionBackend::legacy(Arc::new(resolver.clone())),
            platform.clone(),
            WAIT,
            Duration::from_millis(5),
        ));
        let plan = parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vless-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 12345},
                    "settings": {"users": [{"uuid": "00000000-0000-4000-8000-000000000001"}]},
                    "transport": {"type": "tcp"},
                    "security": {"type": "none"}
                }],
                "outbound": [{
                    "tag": "direct",
                    "protocol": "direct",
                    "dial": {"bindAddress4": "127.0.0.1", "ipStrategy": "ipv4Only"}
                }],
                "route": {
                    "rules": [
                        {"action": {"type": "resolve", "ipStrategy": "ipv4Only", "overrideDest": true}},
                        {"when": {"all": [{"dstIp": ["127.0.0.1/32"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "direct"}},
                        {"action": {"type": "reject"}}
                    ]
                }
            }"#,
        )
        .unwrap();
        let service = VlessTcpService::from_plans_with_network(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            resolver,
            UnscopedServerDialer,
            FirstAddress,
            Some(network),
        )
        .unwrap();
        Self {
            authority,
            platform,
            service,
        }
    }

    fn open(&self, address: Address, port: u16) -> EstablishTarget {
        self.service
            .establish_udp_target(
                &Destination { address, port },
                &CancellationToken::new(),
                Instant::now() + WAIT,
                None,
                None,
            )
            .unwrap()
    }
}

#[tokio::test]
async fn dns_view_captured_before_ip_route_rejects_late_address_before_socket_creation() {
    let fixture = Fixture::new(true);
    let peer = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let domain = Address::Domain("udp-target.test".to_owned());
    let error = fixture
        .service
        .establish_udp_target(
            &Destination {
                address: domain.clone(),
                port,
            },
            &CancellationToken::new(),
            Instant::now() + WAIT,
            None,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            PlainVlessTcpServiceError::UdpPlatform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope
            ))
        ),
        "{error:?}"
    );
    assert_eq!(fixture.platform.report().sockets_created(), 0);
    assert_eq!(fixture.authority.snapshot().active_leases, 0);

    let EstablishTarget::Datagrams { socket: target, .. } = fixture.open(domain, port) else {
        panic!("fresh DNS view must establish UDP");
    };
    let target = target.register().unwrap();
    let source = target.test_socket().local_addr().unwrap();
    assert_eq!(source.ip(), IpAddr::V4(LOOPBACK));
    assert_eq!(target.send(b"fresh-domain").await.unwrap(), 12);
    let mut received = [0; 32];
    let (n, sender) = tokio::time::timeout(WAIT, peer.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..n], b"fresh-domain");
    assert_eq!(sender, source);
}

#[tokio::test]
async fn literal_udp_registration_survives_a_dns_only_update() {
    let fixture = Fixture::new(false);
    let peer = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let EstablishTarget::Datagrams { socket: literal, .. } = fixture.open(Address::Ipv4(LOOPBACK), port) else {
        panic!("literal target must prepare");
    };
    let EstablishTarget::Datagrams { socket: domain, .. } =
        fixture.open(Address::Domain("udp-target.test".to_owned()), port)
    else {
        panic!("domain target must prepare");
    };
    let before = fixture.authority.resolver_scope();
    fixture
        .authority
        .apply_snapshot(snapshot(2, 1, true, 2))
        .unwrap();
    let after = fixture.authority.resolver_scope();
    assert_ne!(before.resolver_version(), after.resolver_version());
    assert_eq!(before.selection_version(), after.selection_version());
    assert_eq!(before.path_version(), after.path_version());
    assert_eq!(
        domain.register().unwrap_err(),
        PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleCandidate),
    );
    let literal = literal.register().unwrap();
    assert_eq!(literal.lease().path().id, PathId(1));
    assert_eq!(literal.send(b"literal").await.unwrap(), 7);
    let mut received = [0; 16];
    let (n, address) = tokio::time::timeout(WAIT, peer.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..n], b"literal");
    assert_eq!(address, literal.test_socket().local_addr().unwrap());
}

#[tokio::test]
async fn established_udp_survives_default_change_and_stops_io_on_revocation() {
    let fixture = Fixture::new(false);
    let peer = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let EstablishTarget::Datagrams { socket: previous, .. } = fixture.open(Address::Ipv4(LOOPBACK), port) else {
        panic!("literal UDP target must establish");
    };
    let previous = previous.register().unwrap();
    assert_eq!(previous.lease().path().id, PathId(1));
    fixture
        .authority
        .apply_snapshot(snapshot(2, 2, true, 2))
        .unwrap();
    let EstablishTarget::Datagrams { socket: current, .. } = fixture.open(Address::Ipv4(LOOPBACK), port) else {
        panic!("replacement default must establish UDP");
    };
    let current = current.register().unwrap();
    assert_eq!(current.lease().path().id, PathId(2));
    assert!(!previous.lease().is_cancelled());
    let former_addr = previous.test_socket().local_addr().unwrap();
    let current_addr = current.test_socket().local_addr().unwrap();
    assert_eq!(previous.send(b"old").await.unwrap(), 3);
    let mut received = [0; 16];
    let (n, sender) = tokio::time::timeout(WAIT, peer.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&received[..n], sender), (b"old".as_slice(), former_addr));
    assert_eq!(peer.send_to(b"old-reply", former_addr).await.unwrap(), 9);
    let n = tokio::time::timeout(WAIT, previous.recv(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..n], b"old-reply");

    peer.send_to(b"queued", former_addr).await.unwrap();
    tokio::time::timeout(WAIT, previous.test_socket().readable())
        .await
        .unwrap()
        .unwrap();
    fixture
        .authority
        .apply_snapshot(snapshot(3, 2, false, 3))
        .unwrap();
    assert!(previous.lease().is_cancelled());
    for denied in [
        previous.send(b"denied").await,
        previous.recv(&mut received).await,
    ] {
        let error = denied.unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<NetworkAdmissionError>()),
            Some(&NetworkAdmissionError::StaleCandidate),
        );
    }
    assert_eq!(current.send(b"new").await.unwrap(), 3);
    let (n, sender) = tokio::time::timeout(WAIT, peer.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&received[..n], sender), (b"new".as_slice(), current_addr));
}

#[tokio::test]
async fn blocked_and_cancelled_udp_have_no_platform_effects() {
    let fixture = Fixture::new(false);
    assert!(matches!(
        fixture.open(Address::Ipv4(Ipv4Addr::new(127, 0, 0, 2)), 9),
        EstablishTarget::Blocked,
    ));
    let stop = CancellationToken::new();
    stop.cancel();
    let error = fixture
        .service
        .establish_udp_target(
            &Destination {
                address: Address::Ipv4(LOOPBACK),
                port: 9,
            },
            &stop,
            Instant::now() + WAIT,
            None,
            None,
        )
        .unwrap_err();
    assert!(is_network_cancellation(&error));
    assert_eq!(fixture.platform.report().policy_calls(), 0);
    assert_eq!(fixture.platform.report().sockets_created(), 0);
}
