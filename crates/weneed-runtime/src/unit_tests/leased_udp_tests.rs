// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_vless_wire::{Address, Destination};

use std::future::poll_fn;
use std::io;
use std::net::UdpSocket;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use crate::network_causal::NetworkTransportOperation;
use crate::{NetworkAdmissionError, NetworkAuthority, PlatformNetworkError};
use crate::unscoped_server_dialer::UnscopedServerDialer;
use crate::plain_vless_tcp::{PlainVlessTcpServiceError, VlessTcpService};
use crate::raw_server_async_bridge::{RawAsyncEstablishError, RawServerEstablishBridge};
use crate::server_network::ServerNetwork;
use crate::server_resolution::ServerResolutionBackend;
use crate::{
    AllowAllSocketPolicy, NetworkPath, NetworkSourceSnapshot, PathId, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketPolicy, PlatformSocketRef,
};

const BOUND: Duration = Duration::from_secs(5);

fn snapshot(
    sequence: u64,
    default: u64,
    resolver_view: u64,
    retain_a: bool,
) -> NetworkSourceSnapshot {
    let path = |id| NetworkPath::new(PathId(id), Some(Ipv4Addr::LOCALHOST.into()));
    let mut paths = vec![path(2)];
    if retain_a {
        paths.push(path(1));
    }
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths,
        resolver_view,
    }
}

fn network(policy: impl PlatformSocketPolicy) -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(policy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomUdp),
    )
    .with_network_authority(NetworkAuthority::from_snapshot(snapshot(1, 1, 1, true)).unwrap())
}

async fn queue_pending_datagram_before_revocation(
    peer: &tokio::net::UdpSocket,
    local: std::net::SocketAddr,
    socket: &tokio::net::UdpSocket,
    payload: &[u8],
) {
    let mut probe = [0_u8; 32];
    assert_eq!(
        socket
            .try_recv(&mut probe)
            .expect_err("clear cached Tokio readability before sending pending datagram")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    peer.send_to(payload, local)
        .await
        .expect("send pending datagram");
    // Wait via `peek` so `payload` is provably queued in the kernel receive buffer
    // before revocation, immune to stale cached readiness or spurious wakeups.
    let peeked = socket
        .peek(&mut probe)
        .await
        .expect("pending datagram must arrive before revocation");
    assert_eq!(&probe[..peeked], payload);
}

#[tokio::test]
async fn leased_udp_keeps_the_established_binding_and_fences_each_revoked_io_step() {
    tokio::time::timeout(BOUND, async {
        let platform = network(AllowAllSocketPolicy);
        let authority = platform.network_authority();
        let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = peer.local_addr().unwrap();
        let deadline = Instant::now() + BOUND;
        let cancel = CancellationToken::new();
        let scope = authority.resolver_scope();
        let socket = platform
            .prepare_udp_connect(target, None, deadline, &cancel, Some(scope))
            .unwrap()
            .register()
            .unwrap();
        let local = socket.socket.local_addr().unwrap();
        let pending = platform
            .prepare_udp_connect(target, None, deadline, &cancel, Some(scope))
            .unwrap();
        let pending_addr = pending.socket.local_addr().unwrap();
        assert!(UdpSocket::bind(pending_addr).is_err());

        authority.apply_snapshot(snapshot(2, 2, 2, true)).unwrap();
        assert_ne!(scope, authority.resolver_scope());
        assert!(!socket.lease().is_cancelled());
        assert_eq!(
            pending.register().unwrap_err(),
            PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleCandidate),
        );
        drop(UdpSocket::bind(pending_addr).unwrap());
        assert_eq!(
            platform
                .prepare_udp_connect(target, None, deadline, &cancel, Some(scope))
                .unwrap_err(),
            PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleResolverScope),
        );
        assert_eq!(platform.report().sockets_created(), 2);

        let pending = platform
            .prepare_udp_connect(
                target,
                None,
                deadline,
                &cancel,
                Some(authority.resolver_scope()),
            )
            .unwrap();
        let pending_addr = pending.socket.local_addr().unwrap();
        cancel.cancel();
        assert_eq!(
            pending.register().unwrap_err(),
            PlatformNetworkError::Cancelled
        );
        drop(UdpSocket::bind(pending_addr).unwrap());
        assert_eq!(authority.snapshot().active_leases, 1);

        assert_eq!(socket.send(b"old-path").await.unwrap(), 8);
        let mut buf = [0; 32];
        let (n, sender) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], sender), (b"old-path".as_slice(), local));
        peer.send_to(b"retained", sender).await.unwrap();
        let n = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"retained");

        queue_pending_datagram_before_revocation(&peer, local, &socket.socket, b"pending").await;
        buf.fill(0);
        authority.apply_snapshot(snapshot(3, 2, 2, false)).unwrap();

        // Enter the I/O gate itself after revocation, even if the relay's
        // outer select previously saw pending cancellation and ready I/O.
        for operation in [
            NetworkTransportOperation::Read,
            NetworkTransportOperation::Write,
        ] {
            let error = poll_fn(|_| socket.poll_admitted(operation, || panic!("revoked syscall")))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<NetworkAdmissionError>(),
                Some(&NetworkAdmissionError::StaleCandidate)
            );
        }
        assert!(socket.send(b"denied").await.is_err());
        assert!(socket.recv(&mut buf).await.is_err());
        let n = socket.socket.recv(&mut buf).await.expect("receive untouched pending datagram");
        assert_eq!(&buf[..n], b"pending", "gated receive must leave the datagram untouched");
        assert_eq!(
            peer.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(socket);
        assert_eq!(authority.snapshot().active_leases, 0);
        drop(UdpSocket::bind(local).unwrap());
    })
    .await
    .unwrap();
}

struct FixtureResolver;

impl Resolver for FixtureResolver {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("literal target must not resolve DNS")
    }
}

fn service(
    platform: PlatformNetwork,
    resolver: impl Resolver + 'static,
    dial_extra: &str,
) -> VlessTcpService<FixtureResolver, UnscopedServerDialer, FirstAddress> {
    let config = parse_native_config_json(&format!(r#"{{
        "general":{{"schema":{{"major":1,"minor":0}}}},
        "inbound":[{{
            "tag":"vless-in",
            "listen":{{"address":"127.0.0.1","port":26298}},"protocol":"vless",
            "settings":{{"users":[{{"uuid":"00000000-0000-4000-8000-000000002620"}}]}},
            "transport":{{"type":"http","settings":{{"httpVersions":["h1"],"host":"fixture.test"}}}}
        }}],
        "outbound":[{{"tag":"direct","protocol":"direct"{dial_extra}}}],
        "route":{{
            "rules":[{{"action":{{"type":"resolve","ipStrategy":"ipv4Only"}}}}],
            "final":"direct"
        }}
    }}"#)).unwrap();
    let network = Arc::new(ServerNetwork::new(
        ServerResolutionBackend::legacy(Arc::new(resolver)),
        platform,
        BOUND,
        Duration::from_millis(5),
    ));
    VlessTcpService::from_plans_with_network(
        &config.inbounds()[0],
        config.outbounds(),
        config.routing(),
        FixtureResolver,
        UnscopedServerDialer,
        FirstAddress,
        Some(network),
    )
    .unwrap()
}

struct ChangeDnsView(NetworkAuthority);

impl Resolver for ChangeDnsView {
    fn lookup(
        &self,
        name: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        assert_eq!(name.as_str(), "udp-view.test");
        self.0.apply_snapshot(snapshot(2, 1, 2, true)).unwrap();
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }
}

#[test]
fn leased_udp_service_uses_the_dns_view_captured_before_resolution() {
    let platform = network(AllowAllSocketPolicy);
    let authority = platform.network_authority();
    let scope = authority.resolver_scope();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let service = service(
        platform.clone(),
        ChangeDnsView(authority.clone()),
        r#","dial":{"ipStrategy":"ipv4Only"}"#,
    );
    let result = service.establish_udp_target(
        &Destination {
            address: Address::Domain("udp-view.test".to_owned()),
            port: target.local_addr().unwrap().port(),
        },
        &CancellationToken::new(),
        Instant::now() + BOUND,
        None,
        None,
    );
    assert!(
        matches!(
            result,
            Err(PlainVlessTcpServiceError::UdpPlatform(
                PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleResolverScope)
            ))
        ),
        "{result:?}"
    );
    assert_ne!(authority.resolver_scope(), scope);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(authority.snapshot().active_leases, 0);
}

struct BlockProtect {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<(String, bool)>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl PlatformSocketPolicy for BlockProtect {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        assert_eq!(descriptor.purpose(), PlatformNetworkPurpose::FreedomUdp);
        self.entered
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send((
                std::thread::current().name().unwrap_or_default().to_owned(),
                tokio::runtime::Handle::try_current().is_ok(),
            ))
            .unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(BOUND)
            .map_err(|_| PlatformPolicyError::Denied)
    }
}

#[test]
fn leased_udp_bridge_cancel_wakes_the_session_and_joins_the_protection_owner() {
    let (entered, callback) = tokio::sync::oneshot::channel();
    let (release, blocked) = mpsc::sync_channel(1);
    let platform = network(BlockProtect {
        entered: Mutex::new(Some(entered)),
        release: Mutex::new(blocked),
    });
    let service = service(platform.clone(), FixtureResolver, "");
    let mut bridge = RawServerEstablishBridge::start(1).unwrap();
    let handle = bridge.handle();
    let stats = bridge.state();
    let target = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let deadline = Instant::now() + BOUND;
    let cancel = CancellationToken::new();
    let worker_cancel = cancel.clone();
    let job = Box::new(move || {
        service.establish_udp_target(
            &Destination {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: target.local_addr().unwrap().port(),
            },
            &worker_cancel,
            deadline,
            None,
            None,
        )
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (verdict, ()) = tokio::join!(handle.establish(job, Some(deadline), &cancel), async {
            let (thread, has_runtime) = tokio::time::timeout(BOUND, callback)
                .await
                .unwrap()
                .unwrap();
            assert!(thread.starts_with("weneed-raw-server-establish-"), "{thread}");
            assert!(!has_runtime);
            cancel.cancel();
        },);
        assert!(matches!(verdict, Err(RawAsyncEstablishError::Cancelled)));
        assert_eq!(
            stats.snapshot_values().2,
            1,
            "worker callback is still owned by the bridge"
        );
        assert_eq!(platform.network_authority().snapshot().active_leases, 1);
    });
    release.send(()).unwrap();
    let report = bridge.shutdown();
    assert!(!report.join_panicked);
    let (queued, _, active, _, submitted, finished, _, dropped, panics, workers) =
        stats.snapshot_values();
    assert_eq!((queued, active, workers, panics), (0, 0, 0, 0));
    assert_eq!((submitted, finished, dropped), (1, 1, 1));
    assert_eq!(platform.report().sockets_created(), 1);
    assert_eq!(platform.report().sockets_bound(), 0);
    assert_eq!(platform.report().connects_started(), 0);
    assert_eq!(platform.network_authority().snapshot().active_leases, 0);
}
