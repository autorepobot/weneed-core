// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A committed destination can outlive a default change. A new one cannot borrow its admission.
use super::*;
use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId};
use tokio::net::UdpSocket;
use weneed_platform_net::platform_network::{
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef,
};
use weneed_protocols::adaptive_udp_nat_pool::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};

const FIRST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const ALIAS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
// Darwin and BSD may require configuring a second loopback address.
// Keep two distinct path identities and require distinct live endpoints there.
const SECOND: Ipv4Addr = if cfg!(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
)) {
    ALIAS
} else {
    FIRST
};

#[path = "udp_bound_source.rs"]
mod bound_source;
#[path = "udp_binding_pressure.rs"]
mod pressure;

struct RequirePath;

impl PlatformSocketPolicy for RequirePath {
    fn requires_network_path(&self) -> bool {
        true
    }

    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        Ok(())
    }
}

fn snapshot(selected: Option<u64>, generation: u64) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: generation,
        default_ipv4: selected.map(PathId),
        paths: vec![
            NetworkPath::new(PathId(1), Some(FIRST.into())),
            NetworkPath::new(PathId(2), Some(SECOND.into())),
        ],
        resolver_view: 0,
    }
}

fn direct(authority: &NetworkAuthority, port: u16) -> Arc<Dispatcher<NoDns, FirstAddress>> {
    configured(authority, port, false, Arc::new(RequirePath))
}

fn configured<P: PlatformSocketPolicy>(
    authority: &NetworkAuthority,
    port: u16,
    explicit: bool,
    policy: Arc<P>,
) -> Arc<Dispatcher<NoDns, FirstAddress>> {
    let mut settings = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"socks","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":port},
            "settings":{"versions":["5"],"udpRelay":true}}],
        "outbound":[{"tag":"egress","protocol":"direct"}],
        "route":{"final":"egress"}
    });
    if explicit {
        settings["outbound"][0]["dial"] = serde_json::json!({"bindAddress4": "127.0.0.1"});
    }
    let config = parse_native_config_json(&settings.to_string()).expect("direct configuration");
    let network = PlatformNetwork::new(policy, PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (tcp, _) = crate::TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        NoDns,
        FirstAddress,
        &network,
    )
    .expect("direct routes");
    let routes = NativeRoutePlanner::new(
        tcp,
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns)),
        authority.clone(),
        false,
    );
    Arc::new(Dispatcher::new(
        routes,
        &config,
        network,
        &BTreeMap::new(),
        None,
    ))
}

fn address(socket: &UdpSocket) -> SocketAddr {
    socket.local_addr().expect("loopback receiver")
}

fn destination(target: SocketAddr) -> Destination {
    Destination::new(Network::Udp, Host::Ip(target.ip()), target.port())
}

enum Writer {
    Server(Arc<AdaptiveUdpNatPool>),
    Full(Box<UdpFullConeOpen>),
}

impl Writer {
    async fn open(server: bool, network: &NetworkAuthority, first: SocketAddr) -> Self {
        let dispatcher = direct(network, first.port());
        Self::open_from(server, dispatcher, first).await
    }

    async fn open_from(
        server: bool,
        dispatcher: Arc<Dispatcher<NoDns, FirstAddress>>,
        first: SocketAddr,
    ) -> Self {
        let shared: Arc<dyn UdpDispatcher> = dispatcher.clone();
        let stop = CancellationToken::new();
        if server {
            let config = AdaptiveUdpNatConfig::new(
                shared,
                None,
                None,
                None,
                None,
                weneed_routing_core::InboundPrincipal::default(),
                weneed_config_adapter::NativeTunUdpNatPlan::default(),
                stop,
            );
            let (pool, _receiver) = AdaptiveUdpNatPool::new(config);
            return Self::Server(pool);
        }
        let open = dispatcher
            .open_full_cone_udp(
                shared,
                UdpFullConeOpenRequest {
                    logical: destination(first),
                    raw_target: Some(first),
                    mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                    filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                    deadline: Instant::now() + Duration::from_secs(30),
                    scope: None,
                    source: None,
                    inbound: None,
                    principal: weneed_routing_core::InboundPrincipal::default(),
                    dns: None,
                    initial_payload: None,
                    dscp: None,
                },
                &stop,
            )
            .await
            .expect("bind initial full-cone socket");
        Self::Full(Box::new(open))
    }

    async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> Result<(), UdpDispatchError> {
        match self {
            Self::Server(pool) => {
                let outcome = pool.send_to(destination(target), payload.to_vec()).await?;
                assert!(
                    !outcome.blocked && !outcome.dropped,
                    "unexpected local rejection"
                );
                Ok(())
            }
            Self::Full(open) => open.writer.send_to(payload, target).await,
        }
    }

    async fn observe(&mut self, to: &UdpSocket, payload: &[u8]) -> SocketAddr {
        self.send(address(to), payload)
            .await
            .expect("local UDP send");
        let mut buffer = [0; 64];
        let (n, source) = to.recv_from(&mut buffer).await.expect("local UDP receipt");
        assert_eq!(&buffer[..n], payload);
        source
    }

    async fn close(mut self) {
        match &mut self {
            Self::Server(pool) => pool.close().await,
            Self::Full(open) => open.writer.close().await.expect("close full-cone writer"),
        }
    }
}

async fn exercise(server: bool, remove_default: bool) {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial default");
    let first = UdpSocket::bind((FIRST, 0))
        .await
        .expect("existing receiver");
    let another = UdpSocket::bind((FIRST, 0)).await.expect("new receiver");
    let control = UdpSocket::bind((FIRST, 0)).await.expect("sharing control");
    let mut writer = Writer::open(server, &authority, address(&first)).await;
    let original = writer.observe(&first, b"initial").await;
    assert_eq!(original.ip(), IpAddr::V4(FIRST));
    assert_eq!(writer.observe(&control, b"same-path").await, original);
    authority
        .apply_snapshot(snapshot((!remove_default).then_some(2), 2))
        .expect("change default");
    assert_eq!(writer.observe(&first, b"existing").await, original);
    let error = writer.send(address(&another), b"new").await.err();
    let received = if error.is_none() {
        let mut bytes = [0; 16];
        let (size, peer) = another.recv_from(&mut bytes).await.expect("new route");
        assert_eq!(&bytes[..size], b"new");
        Some(peer)
    } else {
        None
    };
    let existing = writer.observe(&first, b"after").await;
    let active = authority.snapshot().active_leases;
    writer.close().await;
    let remaining = authority.snapshot().active_leases;
    println!(
        "lease server={server} no_default={remove_default} old={original} new={received:?} after={existing} error={error:?} active={active} remaining={remaining}"
    );
    assert_eq!(remaining, 0, "all physical leases must close");
    assert_eq!(existing, original);
    if remove_default {
        assert!(
            matches!(
                error,
                Some(UdpDispatchError::Platform(
                    crate::PlatformNetworkError::NetworkAdmission(
                        crate::NetworkAdmissionError::NoDefaultPath
                    )
                ))
            ),
            "a new mapping must not borrow the only remaining lease: {error:?}"
        );
        assert_eq!(active, 1);
    } else {
        assert_eq!(received.map(|s| s.ip()), Some(IpAddr::V4(SECOND)));
        assert_ne!(received, Some(original));
        assert_eq!(
            active, 2,
            "distinct admitted paths require independent sockets"
        );
    }
}

async fn bounded(server: bool, remove_default: bool) {
    tokio::time::timeout(Duration::from_secs(45), exercise(server, remove_default))
        .await
        .expect("bounded default transition");
}

#[tokio::test]
async fn server_selects_the_current_path_for_new_mappings() {
    bounded(true, false).await;
}

#[tokio::test]
async fn full_cone_selects_the_current_path_for_new_mappings() {
    bounded(false, false).await;
}

#[tokio::test]
async fn server_keeps_established_only_when_the_default_disappears() {
    bounded(true, true).await;
}

#[tokio::test]
async fn full_cone_keeps_established_only_when_the_default_disappears() {
    bounded(false, true).await;
}

async fn changed_binding(server: bool, group: bool, same_id: bool) {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial path");
    let first = UdpSocket::bind((FIRST, 0))
        .await
        .expect("original receiver");
    let second = UdpSocket::bind((FIRST, 0)).await.expect("new receiver");
    let third = UdpSocket::bind((FIRST, 0))
        .await
        .expect("restored receiver");
    let mut writer = if group {
        let network = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
            .with_network_authority(authority.clone());
        let (mut dispatcher, _selector) = build_group_udp_dispatcher(true, false);
        Arc::get_mut(&mut dispatcher)
            .expect("own dispatcher")
            .outbound_platforms = Arc::from([network.clone(), network]);
        Writer::open_from(server, dispatcher, address(&first)).await
    } else {
        Writer::open(server, &authority, address(&first)).await
    };
    let original = writer.observe(&first, b"initial").await;
    let mut changed = snapshot(Some(2), 2);
    if same_id {
        changed.default_ipv4 = Some(PathId(1));
        changed.paths = vec![
            NetworkPath::new(PathId(1), Some(SECOND.into()))
                .with_additional_local_addresses(vec![FIRST.into()]),
        ];
    }
    authority.apply_snapshot(changed).expect("new primary");
    let old_peer = writer.observe(&first, b"old").await;
    let new_peer = writer.observe(&second, b"new").await;
    if !same_id {
        authority
            .apply_snapshot(snapshot(Some(1), 3))
            .expect("restore primary");
        assert_eq!(writer.observe(&third, b"reused").await, original);
        assert_eq!(writer.observe(&second, b"established").await, new_peer);
    }
    let active = authority.snapshot().active_leases;
    writer.close().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while authority.snapshot().active_leases != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all physical sockets released");
    println!(
        "binding server={server} group={group} same_id={same_id} first={original} old={old_peer} new={new_peer} active={active} remaining=0"
    );
    assert_eq!(old_peer, original);
    assert_eq!(new_peer.ip(), IpAddr::V4(SECOND));
    assert_ne!(new_peer, original);
    assert_eq!(active, 2);
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn direct_server_rechecks_a_changed_source_on_the_same_path() {
    tokio::time::timeout(Duration::from_secs(45), changed_binding(true, false, true))
        .await
        .expect("server change");
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn full_cone_rechecks_a_changed_source_on_the_same_path() {
    tokio::time::timeout(Duration::from_secs(45), changed_binding(false, false, true))
        .await
        .expect("full-cone change");
}

#[tokio::test]
async fn a_selector_group_keeps_the_real_lease_for_subsequent_mappings() {
    tokio::time::timeout(Duration::from_secs(45), changed_binding(true, true, false))
        .await
        .expect("group change");
}

#[tokio::test]
async fn a_reselected_path_shares_an_existing_eligible_socket() {
    tokio::time::timeout(Duration::from_secs(45), changed_binding(true, false, false))
        .await
        .expect("restore selection");
}

#[tokio::test]
async fn a_full_cone_reselected_path_can_use_its_original_socket() {
    tokio::time::timeout(
        Duration::from_secs(45),
        changed_binding(false, false, false),
    )
    .await
    .expect("restore selection");
}
