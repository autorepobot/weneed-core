// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::BTreeMap;

use weneed_config_adapter::{
    NativeBindSourceMode, NativeTunUdpNatPolicy, parse_native_config_json,
};
use weneed_routing_core::{FirstAddress, IpPrefix, ResolveError, ResolveQuery, Resolver};

use crate::platform_network::{InboundSourceContext, OutboundDialConfig, with_inbound_source_context};
use crate::routing_resolution::NativeRoutePlanner;
use crate::{AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage};

#[path = "udp_lease_continuity.rs"]
mod udp_lease_continuity;

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _domain: &weneed_routing_core::DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn permissive_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn build_group_udp_dispatcher(
    interrupt_existing: bool,
    udp_connect: bool,
) -> (
    Arc<Dispatcher<NoDns, FirstAddress>>,
    Arc<crate::OutboundGroupRegistry>,
) {
    build_group_udp_dispatcher_with_blackhole(interrupt_existing, udp_connect, false)
}

fn build_group_udp_dispatcher_with_blackhole(
    interrupt_existing: bool,
    udp_connect: bool,
    blackhole_first: bool,
) -> (
    Arc<Dispatcher<NoDns, FirstAddress>>,
    Arc<crate::OutboundGroupRegistry>,
) {
    let rules = if udp_connect {
        serde_json::json!([{
            "when": { "network": ["udp"] },
            "action": { "type": "route", "outbound": "sel", "udpConnect": true }
        }])
    } else {
        serde_json::json!([])
    };
    let cfg_json = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 18299 },
            "settings": { "versions": ["5"], "udpRelay": true }
        }],
        "outbound": [
            { "tag": "direct-a", "protocol": "direct" },
            { "tag": "direct-b", "protocol": "direct" },
            {
                "tag": "sel",
                "group": "selector",
                "settings": {
                    "members": ["direct-a", "direct-b"],
                    "default": "direct-a",
                    "interruptExisting": interrupt_existing
                }
            }
        ],
        "route": {
            "rules": rules,
            "final": "sel"
        }
    });
    let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
    let reg = Arc::new(crate::OutboundGroupRegistry::from_config(&config));
    let net = permissive_platform();
    let (tcp_routes, _) = crate::TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        NoDns,
        FirstAddress,
        &net,
    )
    .unwrap();
    let routes = NativeRoutePlanner::new(
        tcp_routes.with_groups(Some(Arc::clone(&reg))),
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns)),
        net.network_authority().clone(),
        false,
    );
    let mut dispatcher = Dispatcher::new(routes, &config, net, &BTreeMap::new(), None);
    if blackhole_first {
        dispatcher.endpoints[0] = Endpoint::Blackhole;
    }
    (Arc::new(dispatcher), reg)
}

#[tokio::test]
async fn udp_respects_the_selected_path_family_when_the_policy_requires_a_lease() {
    use weneed_platform_net::platform_network::{
        PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef,
    };

    struct WithPath;

    impl PlatformSocketPolicy for WithPath {
        fn requires_network_path(&self) -> bool {
            true
        }

        fn protect(&self, _: PlatformSocketDescriptor, _: PlatformSocketRef<'_>) -> Result<(), PlatformPolicyError> {
            Ok(())
        }
    }

    let id = crate::PathId(9);
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1, accepted_sequence: 1, default_ipv4: Some(id),
        paths: vec![crate::NetworkPath::new(id, Some(v4))], resolver_view: 0,
    }).expect("IPv4-only source");
    let platform = PlatformNetwork::new(Arc::new(WithPath), PlatformNetworkCoverage::all())
        .with_network_authority(authority);
    let (mut dispatcher, _) = build_group_udp_dispatcher(false, false);
    Arc::get_mut(&mut dispatcher).expect("fresh dispatcher").outbound_platforms =
        Arc::from([platform.clone()]);
    let receiver = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("receiver");
    let good = receiver.local_addr().expect("IPv4 destination");
    let bad = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), good.port());
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    let purpose = crate::PlatformNetworkPurpose::FreedomUdp;
    assert!(matches!(
        platform.connect_udp_with_lease(purpose, bad, None, deadline, &cancel, None),
        Err(crate::PlatformNetworkError::SourceFamilyMismatch)
    ));
    let targets = [bad, good].map(|address| crate::tcp_dispatcher::DirectSocketTarget {
        address, source: None, verify_connected_peer: false,
    });
    let (chosen, binding) = dispatcher
        .select_direct_udp_target(0, targets.into(), None, &weneed_routing_core::RouteOptions::default(), deadline, &cancel)
        .await.expect("eligible target");
    assert_eq!(chosen, good, "the first family cannot obtain a compatible source");
    let socket = binding.platform(&platform)
        .connect_udp_with_lease(purpose, chosen, binding.source(), deadline, &cancel, None)
        .expect("admitted fallback socket");
    let mut data=[0;4];
    let (size, peer) = tokio::time::timeout(Duration::from_secs(30),async {
        assert_eq!(socket.send(b"one").await.expect("single write"),3);
        receiver.recv_from(&mut data).await.expect("delivery")
    }).await.expect("bounded UDP loopback");
    assert_eq!(peer.ip(), v4);
    assert_eq!(&data[..size], b"one");
    drop(socket);
    assert_eq!(platform.network_authority().snapshot().active_leases, 0);
}

#[tokio::test]
async fn direct_udp_uses_the_first_eligible_source_family() {
    let (dispatcher, _) = build_group_udp_dispatcher(false, false);
    let candidate = |address, source| crate::tcp_dispatcher::DirectSocketTarget {
        address, source: Some(source), verify_connected_peer: false,
    };
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let other = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let wrong = candidate(SocketAddr::new(other, 443), ip);
    let usable = candidate(SocketAddr::new(ip, 443), ip);
    let stop = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    let (peer, binding) = dispatcher
        .select_direct_udp_target(0, vec![wrong, usable], None, &weneed_routing_core::RouteOptions::default(), deadline, &stop)
        .await
        .expect("second family remains usable");
    assert_eq!(peer, usable.address);
    assert_eq!(binding.source(), Some(ip));
    let error = dispatcher
        .select_direct_udp_target(0, vec![wrong], None, &weneed_routing_core::RouteOptions::default(), deadline, &stop)
        .await
        .expect_err("no compatible family");
    assert!(matches!(
        error,
        UdpDispatchError::Platform(crate::PlatformNetworkError::SourceFamilyMismatch)
    ));
}

#[test]
fn udp_uses_the_same_group_selection_as_its_route_planner() {
    let reserved = crate::test_ports::reserve_v4_tcp().expect("group listener reservation");
    let port = reserved.local_addr().expect("reservation address").port();
    let doc = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{"tag":"input","protocol":"socks","listen":{"address":"127.0.0.1","port":port},
                     "settings":{"versions":["5"],"udpRelay":true}}],
        "outbound": [
            { "tag": "a", "protocol": "direct" },
            { "tag": "b", "protocol": "direct" },
            { "tag": "selector", "group": "selector", "settings": { "members": ["a", "b"], "default": "a" } },
            { "tag": "checks", "group": "fallback", "settings": {
                "members": ["a", "b"], "healthCheck": {"maxFailedTimes":1}
            }}
        ],
        "route": { "final": "selector" }
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("shared route plan");
    let first = Arc::new(crate::OutboundGroupRegistry::from_config(&plan));
    let second = Arc::new(crate::OutboundGroupRegistry::from_config(&plan));
    let net = permissive_platform();
    let _checks = crate::outbound_group::PreparedHealthCheck::from_config(
        &plan,
        crate::outbound_group::HealthCheckConfigInputs {
            registry: Arc::clone(&first),
            platform: &net,
            live_reload: None,
            raw_endpoints: &BTreeMap::new(),
            resolution_backend: None,
            fallback_resolver: None,
            dns_slot: None,
        },
    );
    let (routes, _) = crate::TcpDispatcher::from_native_plans(
        plan.outbounds(),
        plan.routing(),
        NoDns,
        FirstAddress,
        &net,
    )
    .expect("prepare routes");
    let routes = NativeRoutePlanner::new(
        routes.with_groups(Some(Arc::clone(&second))),
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns)),
        net.network_authority().clone(),
        false,
    );
    let dispatcher = Dispatcher::new(routes, &plan, net, &BTreeMap::new(), None);
    first
        .select_member("selector", "b")
        .expect("change unrelated selector");
    assert_ne!(first.selection_epoch(), second.selection_epoch());
    assert_eq!(dispatcher.group_selection_epoch(), second.selection_epoch());
    drop(first);
    second
        .select_member("selector", "b")
        .expect("change local selector");
    assert_eq!(dispatcher.group_selection_epoch(), second.selection_epoch());
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-02 interruptExisting cancellation across per-destination, full-cone adaptive, full-cone connected, server UDP, and negative interruptExisting=false contrast"
)]
async fn outbound_group_interrupt_existing_cancels_active_udp_sessions() {
    let echo_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, src)) = echo_sock.recv_from(&mut buf).await {
            let _ = echo_sock.send_to(&buf[..n], src).await;
        }
    });
    let dst = Destination::new(Network::Udp, Host::Ip(echo_addr.ip()), echo_addr.port());
    let cancel = CancellationToken::new();

    // 1. Positive (`interruptExisting: true`): per-destination, Full-Cone Direct Adaptive,
    //    and Server UDP (`plan_server_udp_route` + `bind_server_direct_udp_socket` + `open_outbound_index`).
    let (disp, reg) = build_group_udp_dispatcher(true, false);
    let disp_dyn: Arc<dyn UdpDispatcher> = Arc::clone(&disp) as Arc<dyn UdpDispatcher>;

    // 1a. Per-destination UDP session.
    let open_pd = disp
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                echo_addr,
                Instant::now() + Duration::from_secs(3),
            ),
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(open_pd.outbound_index, 0);
    let (mut pd_reader, mut pd_writer) = open_pd.connection.unwrap().split();
    pd_writer.send(b"hello-pd").await.unwrap();
    let got_pd = tokio::time::timeout(Duration::from_secs(2), pd_reader.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_pd, b"hello-pd");

    // 1b. Full-Cone Direct Adaptive UDP session.
    let mut fc_open = disp
        .open_full_cone_udp(
            Arc::clone(&disp_dyn),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: dst.clone(),
                raw_target: Some(echo_addr),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some("127.0.0.1:45001".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: Some(b"hello-fc"),
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(fc_open.outbound_index, 0);
    fc_open.writer.send_to(b"hello-fc", echo_addr).await.unwrap();
    let got_fc = tokio::time::timeout(Duration::from_secs(2), fc_open.reader.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_fc.payload, b"hello-fc");

    // 1c. Server UDP route plan + DirectBucket socket + explicit proxy/scoped open.
    let client_src: SocketAddr = "127.0.0.1:45002".parse().unwrap();
    let srv_plan = disp
        .plan_server_udp_route(
            ServerUdpRouteRequest {
                logical: dst.clone(),
                base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some(client_src),
                local_addr: None,
                source_rewritten: false,
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: Some(b"hello-srv".to_vec()),
                capture_domain: None,
            },
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv_plan.bucket.outbound_index, 0);
    let ServerUdpOutboundKind::Direct { binding, .. } = srv_plan.outbound_kind else {
        panic!("expected a group-selected direct UDP route");
    };
    assert!(binding.group_cancel.is_some());
    let bound_srv = disp
        .bind_server_direct_udp_socket(
            ServerDirectUdpBindRequest {
                outbound_index: srv_plan.bucket.outbound_index,
                real_remote: echo_addr,
                binding,
                source: Some(client_src),
                route_udp_noise: None,
                deadline: Instant::now() + Duration::from_secs(3),
            },
            &cancel,
        )
        .await
        .unwrap();
    let srv_auth = bound_srv.authority.as_ref().expect("group authority");
    let srv_lease = bound_srv.lease.as_ref().expect("group lease");
    assert!(
        srv_auth.with_path_lease_admission(srv_lease, || ()).is_ok(),
        "server direct UDP lease must be valid before member switch"
    );
    let open_srv_scoped = disp
        .open_outbound_index(
            weneed_protocols::udp_hooks::UdpOutboundOpenRequest {
                outbound_index: srv_plan.bucket.outbound_index,
                selection: None,
                logical: dst.clone(),
                allow_multi_target: false,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some(client_src),
            },
            &cancel,
        )
        .await
        .unwrap();
    let (mut srv_scoped_r, mut srv_scoped_w) = open_srv_scoped.connection.unwrap().split();

    // Spawn blocked receivers BEFORE switching member!
    let pd_recv_task = tokio::spawn(async move { pd_reader.recv().await });
    let fc_recv_task = tokio::spawn(async move { fc_open.reader.recv_from().await });
    let srv_recv_task = tokio::spawn(async move { srv_scoped_r.recv().await });
    tokio::task::yield_now().await;

    // Trigger member switch `direct-a` -> `direct-b` with `interruptExisting: true`!
    assert!(reg.select_member("sel", "direct-b").unwrap());

    // ALL active readers & writers MUST terminate immediately with Cancelled!
    let pd_res = tokio::time::timeout(Duration::from_secs(1), pd_recv_task)
        .await
        .expect("pd reader must wake immediately")
        .unwrap();
    assert!(matches!(
        pd_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(matches!(
        pd_writer.send(b"after-switch").await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));

    let fc_res = tokio::time::timeout(Duration::from_secs(1), fc_recv_task)
        .await
        .expect("full-cone reader must wake immediately")
        .unwrap();
    assert!(matches!(
        fc_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(matches!(
        fc_open.writer.send_to(b"after-switch", echo_addr).await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));

    let srv_res = tokio::time::timeout(Duration::from_secs(1), srv_recv_task)
        .await
        .expect("server scoped reader must wake immediately")
        .unwrap();
    assert!(matches!(
        srv_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(matches!(
        srv_scoped_w.send(b"after-switch").await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));

    // Server DirectBucket lease must become revoked immediately after member switch!
    let mut lease_revoked = false;
    for _ in 0..40 {
        if srv_auth.with_path_lease_admission(srv_lease, || ()).is_err() {
            lease_revoked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        lease_revoked,
        "server direct UDP authority lease must be revoked on interruptExisting switch"
    );

    // 2. Positive (`udpConnect: true` Full-Cone Direct Connected):
    let (disp_conn, reg_conn) = build_group_udp_dispatcher(true, true);
    let disp_conn_dyn: Arc<dyn UdpDispatcher> =
        Arc::clone(&disp_conn) as Arc<dyn UdpDispatcher>;
    let mut fc_conn = disp_conn
        .open_full_cone_udp(
            disp_conn_dyn,
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: dst.clone(),
                raw_target: Some(echo_addr),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some("127.0.0.1:45003".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: Some(b"conn-fc"),
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    let conn_recv_task = tokio::spawn(async move { fc_conn.reader.recv_from().await });
    tokio::task::yield_now().await;
    assert!(reg_conn.select_member("sel", "direct-b").unwrap());
    let conn_res = tokio::time::timeout(Duration::from_secs(1), conn_recv_task)
        .await
        .expect("connected full-cone reader must wake immediately")
        .unwrap();
    assert!(matches!(
        conn_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(matches!(
        fc_conn.writer.send_to(b"after", echo_addr).await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));

    // 3. Negative (`interruptExisting: false`): member switch MUST NOT cancel active UDP sessions!
    let (disp_keep, reg_keep) = build_group_udp_dispatcher(false, false);
    let open_keep = disp_keep
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                echo_addr,
                Instant::now() + Duration::from_secs(3),
            ),
            &cancel,
        )
        .await
        .unwrap();
    let (mut keep_r, mut keep_w) = open_keep.connection.unwrap().split();
    assert!(reg_keep.select_member("sel", "direct-b").unwrap());
    keep_w.send(b"still-alive").await.unwrap();
    let alive_reply = tokio::time::timeout(Duration::from_secs(2), keep_r.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alive_reply, b"still-alive");

    echo_task.abort();
}

#[tokio::test]
async fn blackhole_full_cone_group_cancel_spawns_no_task() {
    use super::super::connections::wrap_full_cone_open_with_group_cancel;
    use crate::outbound_group::GroupCancellation;

    let (disp, reg) = build_group_udp_dispatcher_with_blackhole(true, false, true);
    let disp_dyn: Arc<dyn UdpDispatcher> = Arc::clone(&disp) as Arc<dyn UdpDispatcher>;
    let dst_addr: SocketAddr = "198.51.100.77:5353".parse().unwrap();
    let dst = Destination::new(Network::Udp, Host::Ip(dst_addr.ip()), dst_addr.port());
    let cancel = CancellationToken::new();

    let mut bh_open = disp
        .open_full_cone_udp(
            Arc::clone(&disp_dyn),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: dst.clone(),
                raw_target: Some(dst_addr),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some("127.0.0.1:45101".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: Some(b"bh-init"),
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert!(bh_open.reader.is_blackhole());
    bh_open.writer.send_to(b"bh-ok", dst_addr).await.unwrap();

    // Dropping or closing sibling blackhole opens must not cancel the group or leak tasks.
    let bh_dropped = disp
        .open_full_cone_udp(
            Arc::clone(&disp_dyn),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: dst.clone(),
                raw_target: Some(dst_addr),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some("127.0.0.1:45102".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    drop(bh_dropped);

    let mut bh_closed = disp
        .open_full_cone_udp(
            disp_dyn,
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: dst,
                raw_target: Some(dst_addr),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(3),
                scope: None,
                source: Some("127.0.0.1:45103".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    bh_closed.writer.close().await.unwrap();
    bh_open.writer.send_to(b"still-active", dst_addr).await.unwrap();

    // Calling wrap_full_cone_open_with_group_cancel outside a Tokio runtime proves zero tokio::spawn.
    std::thread::spawn(|| {
        let tok = CancellationToken::new();
        let gc = GroupCancellation::from_tokens(vec![tok]).unwrap();
        let wrapped = wrap_full_cone_open_with_group_cancel(UdpFullConeOpen::blackhole(0), gc);
        assert!(wrapped.reader.is_blackhole());
    })
    .join()
    .expect("blackhole group-cancel wrapper must not spawn a Tokio task");

    let bh_recv_task = tokio::spawn(async move { bh_open.reader.recv_from().await });
    tokio::task::yield_now().await;

    assert!(reg.select_member("sel", "direct-b").unwrap());

    let bh_res = tokio::time::timeout(Duration::from_secs(1), bh_recv_task)
        .await
        .expect("blackhole full-cone reader must wake immediately on group switch")
        .unwrap();
    assert!(matches!(
        bh_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(matches!(
        bh_open.writer.send_to(b"after-switch", dst_addr).await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
}

#[tokio::test]
async fn wrapped_full_cone_linked_cancel_cancels_on_drop_and_close() {
    use super::super::connections::{
        link_group_cancellation, wrap_full_cone_open_with_cancel,
    };
    use crate::outbound_group::GroupCancellation;

    // 1. Dropping both halves without close() cancels the linked child token.
    let parent = CancellationToken::new();
    let group_tok = CancellationToken::new();
    let gc = GroupCancellation::from_tokens(vec![group_tok.clone()]);
    let child = link_group_cancellation(&parent, gc);
    let wrapped_drop =
        wrap_full_cone_open_with_cancel(UdpFullConeOpen::blackhole(0), child.clone());
    assert!(!child.is_cancelled());
    drop(wrapped_drop.reader);
    assert!(
        !child.is_cancelled(),
        "dropping only the reader must not cancel child while writer is still alive"
    );
    drop(wrapped_drop.writer);
    assert!(
        child.is_cancelled(),
        "dropping both halves without close() must cancel the linked child token"
    );
    assert!(!parent.is_cancelled());
    assert!(!group_tok.is_cancelled());

    // 2. Calling writer.close() immediately cancels the linked child token and wakes reader.
    let parent2 = CancellationToken::new();
    let group_tok2 = CancellationToken::new();
    let gc2 = GroupCancellation::from_tokens(vec![group_tok2.clone()]);
    let child2 = link_group_cancellation(&parent2, gc2);
    let mut wrapped_close =
        wrap_full_cone_open_with_cancel(UdpFullConeOpen::blackhole(0), child2.clone());
    let r2_task = tokio::spawn(async move { wrapped_close.reader.recv_from().await });
    tokio::task::yield_now().await;
    wrapped_close.writer.close().await.unwrap();
    assert!(
        child2.is_cancelled(),
        "writer.close() must cancel the linked child token"
    );
    let r2_res = tokio::time::timeout(Duration::from_secs(1), r2_task)
        .await
        .expect("reader must wake immediately when writer.close() cancels child token")
        .unwrap();
    assert!(matches!(
        r2_res,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert!(!parent2.is_cancelled());
    assert!(!group_tok2.is_cancelled());
}

#[tokio::test]
async fn direct_icmp_dial_params_honors_fib_mark_cidr_and_bind_source_mode() {
    let dst_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let cidr_v4 = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24).unwrap();

    // Positive 1: FreeBSD routing_table + routing_mark + CIDR bindAddress4 sampling.
    let dial_cidr = OutboundDialConfig {
        routing_table: Some(7),
        routing_mark: 0x1234,
        bind_v4: Some(cidr_v4),
        ..OutboundDialConfig::default()
    };
    let plat_cidr = PlatformNetwork::default().with_outbound_dial(dial_cidr);
    let params_cidr = resolve_direct_icmp_dial_params(&plat_cidr, None, None, dst_v4).unwrap();
    assert_eq!(params_cidr.routing_table, Some(7));
    assert_eq!(params_cidr.routing_mark, Some(0x1234));
    let sampled = params_cidr
        .source_ip
        .expect("CIDR bindAddress4 must sample a source IP");
    assert!(
        cidr_v4.contains(sampled),
        "sampled source IP {sampled} must lie inside {cidr_v4:?}"
    );

    // Positive 2: bindSourceMode = InboundClient honors client_peer_ip via InboundSourceContext.
    let dial_client = OutboundDialConfig {
        bind_source_mode: Some(NativeBindSourceMode::InboundClient),
        ..OutboundDialConfig::default()
    };
    let plat_client = PlatformNetwork::default().with_outbound_dial(dial_client);
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
    let params_client = with_inbound_source_context(
        InboundSourceContext {
            client_peer_ip: Some(client_ip),
            inbound_local_ip: None,
        },
        async { resolve_direct_icmp_dial_params(&plat_client, None, None, dst_v4) },
    )
    .await
    .unwrap();
    assert_eq!(params_client.source_ip, Some(client_ip));

    // Positive 3: bindSourceMode = InboundLocal honors inbound_local_ip.
    let dial_local = OutboundDialConfig {
        bind_source_mode: Some(NativeBindSourceMode::InboundLocal),
        ..OutboundDialConfig::default()
    };
    let plat_local = PlatformNetwork::default().with_outbound_dial(dial_local);
    let local_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let params_local = with_inbound_source_context(
        InboundSourceContext {
            client_peer_ip: None,
            inbound_local_ip: Some(local_ip),
        },
        async { resolve_direct_icmp_dial_params(&plat_local, None, None, dst_v4) },
    )
    .await
    .unwrap();
    assert_eq!(params_local.source_ip, Some(local_ip));

    // Negative: mismatched family on InboundClient (IPv6 client for IPv4 dst) must NOT leak IPv6 source.
    let params_mismatch = with_inbound_source_context(
        InboundSourceContext {
            client_peer_ip: Some("2001:db8::9".parse().unwrap()),
            inbound_local_ip: None,
        },
        async { resolve_direct_icmp_dial_params(&plat_client, None, None, dst_v4) },
    )
    .await
    .unwrap();
    assert_eq!(params_mismatch.source_ip, None);
}
