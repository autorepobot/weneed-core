// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cached direct routes must retain their original interruption domain.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BindingHint {
    Fresh,
    Aged,
    Cleared,
}

async fn check_rebound_member(hint: BindingHint) {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial source");
    let network = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (mut dispatcher, registry) = build_group_udp_dispatcher(true, false);
    Arc::get_mut(&mut dispatcher)
        .expect("own dispatcher")
        .outbound_platforms = Arc::from([network.clone(), network]);
    let peer = receiver().await;
    let mut writer = Writer::open_from(true, dispatcher.clone(), address(&peer)).await;
    let failed = writer
        .send(address(&peer), &vec![1; 65_535])
        .await
        .expect_err("too large for IPv4");
    assert!(matches!(failed, UdpDispatchError::Io(_)));
    let group = {
        let mut active = dispatcher
            .recent_server_group_cancels
            .lock()
            .expect("route hints");
        let (observed, token) = active.get_mut(&(0, None)).expect("planned member");
        if hint == BindingHint::Aged {
            // Move only this synthetic hint beyond the ten-second lifetime.
            *observed = observed
                .checked_sub(Duration::from_secs(11))
                .expect("older timestamp");
        }
        token.clone()
    };
    if hint == BindingHint::Cleared {
        dispatcher.record_server_group_cancel(0, None, None);
    }
    assert!(!group.is_cancelled());
    authority
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("change default");
    let from = writer.observe(&peer, b"same logical target").await;
    assert_eq!(from.ip(), IpAddr::V4(SECOND));
    let cached = dispatcher
        .lookup_recent_server_group_cancel(0, None)
        .is_some();
    let Writer::Server(pool) = &writer else {
        panic!("server pool");
    };
    assert!(registry.select_member("sel", "direct-b").expect("switch"));
    assert!(group.is_cancelled(), "selection really was interrupted");
    let returned = tokio::time::timeout(Duration::from_secs(15), async {
        let mut check = tokio::time::interval(Duration::from_millis(20));
        loop {
            let stats = pool.stats_snapshot();
            if stats.active_direct_sockets == 0
                && stats.active_reader_tasks == 0
                && authority.snapshot().active_leases == 0
            {
                return;
            }
            check.tick().await;
        }
    })
    .await;
    let stats = pool.stats_snapshot();
    let leases = authority.snapshot().active_leases;
    println!(
        "member hint={hint:?} replacement={from} recent={cached} group_cancelled=true leases={leases} stats={stats:?}"
    );
    writer.close().await;
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(
        returned.is_ok(),
        "logical route lost group ownership: {hint:?}, {leases}, {stats:?}"
    );
}

#[tokio::test]
async fn a_recent_member_hint_cancels_a_replacement_socket() {
    tokio::time::timeout(
        Duration::from_secs(45),
        check_rebound_member(BindingHint::Fresh),
    )
    .await
    .expect("fresh hint");
}

#[tokio::test]
async fn an_expired_member_hint_does_not_detach_a_replacement_socket() {
    tokio::time::timeout(
        Duration::from_secs(45),
        check_rebound_member(BindingHint::Aged),
    )
    .await
    .expect("expired hint");
}

#[tokio::test]
async fn a_cleared_member_hint_does_not_detach_a_replacement_socket() {
    tokio::time::timeout(
        Duration::from_secs(45),
        check_rebound_member(BindingHint::Cleared),
    )
    .await
    .expect("cleared hint");
}

fn mixed_routes(
    authority: &NetworkAuthority,
    independent_port: u16,
    interrupt: bool,
) -> (
    Arc<Dispatcher<NoDns, FirstAddress>>,
    Arc<crate::OutboundGroupRegistry>,
) {
    let settings = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"ingress","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":independent_port},
            "settings":{"versions":["5"],"udpRelay":true}}],
        "outbound":[
            {"tag":"direct-a","protocol":"direct"},
            {"tag":"direct-b","protocol":"direct"},
            {"tag":"sel","group":"selector","settings":{
                "members":["direct-a","direct-b"],"default":"direct-a","interruptExisting":interrupt}}
        ],
        "route":{"rules":[{
            "when":{"dstPort":[independent_port]},
            "action":{"type":"route","outbound":"direct-a"}
        }],"final":"sel"}
    });
    let config =
        parse_native_config_json(&settings.to_string()).expect("mixed direct configuration");
    let group = Arc::new(crate::OutboundGroupRegistry::from_config(&config));
    let network = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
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
        tcp.with_groups(Some(Arc::clone(&group))),
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns)),
        authority.clone(),
        false,
    );
    let dispatcher = Dispatcher::new(routes, &config, network, &BTreeMap::new(), None);
    (Arc::new(dispatcher), group)
}

async fn independent_target(group_first: bool, interrupt: bool) {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("stable path");
    let direct = receiver().await;
    let grouped = receiver().await;
    let related = receiver().await;
    let (dispatcher, registry) = mixed_routes(&network, address(&direct).port(), interrupt);
    let mut writer = Writer::open_from(true, dispatcher, address(&direct)).await;
    let (plain, selected) = if group_first {
        let picked = writer.observe(&grouped, b"group").await;
        (writer.observe(&direct, b"independent").await, picked)
    } else {
        let own = writer.observe(&direct, b"independent").await;
        (own, writer.observe(&grouped, b"group").await)
    };
    assert_eq!(writer.observe(&related, b"same generation").await, selected);
    let Writer::Server(pool) = &writer else {
        panic!("expected a server pool")
    };
    let initial = pool.stats_snapshot();
    assert!(registry.select_member("sel", "direct-b").expect("switch"));
    let settled = tokio::time::timeout(Duration::from_secs(12), async {
        let mut refresh = tokio::time::interval(Duration::from_millis(20));
        loop {
            let active = pool.stats_snapshot();
            if active.active_reader_tasks == 1
                && active.active_direct_sockets == 1
                && network.snapshot().active_leases == 1
            {
                return;
            }
            refresh.tick().await;
        }
    })
    .await;
    let after = pool.stats_snapshot();
    println!(
        "mixed first_group={group_first} interrupt={interrupt} direct={plain} grouped={selected} before={} after={}",
        initial.active_direct_sockets, after.active_direct_sockets
    );
    assert_eq!(
        plain != selected,
        interrupt,
        "only independent interruption scopes need separate ports"
    );
    assert_eq!(initial.active_direct_sockets, 1 + usize::from(interrupt));
    settled.expect("only the selected generation may stop");
    assert_eq!(
        writer.observe(&direct, b"independent survivor").await,
        plain
    );
    let replacement = writer.observe(&grouped, b"new member").await;
    assert_ne!(replacement, plain);
    assert_eq!(writer.observe(&related, b"new sibling").await, replacement);
    writer.close().await;
    assert_eq!(network.snapshot().active_leases, 0);
}

#[tokio::test]
async fn an_interruptible_direct_group_does_not_adopt_an_independent_socket() {
    tokio::time::timeout(Duration::from_secs(45), independent_target(false, true))
        .await
        .expect("independent first");
}

#[tokio::test]
async fn an_independent_target_does_not_inherit_a_direct_group_interruption() {
    tokio::time::timeout(Duration::from_secs(45), independent_target(true, true))
        .await
        .expect("group first");
}

#[tokio::test]
async fn a_non_interrupting_group_can_share_the_same_physical_binding() {
    tokio::time::timeout(Duration::from_secs(45), independent_target(true, false))
        .await
        .expect("no interruption");
}

async fn planned_binding(
    dispatcher: &Dispatcher<NoDns, FirstAddress>,
    peer: SocketAddr,
    stop: &CancellationToken,
) -> ServerDirectUdpBindRequest {
    let plan = dispatcher
        .plan_server_udp_route(
            ServerUdpRouteRequest {
                logical: destination(peer),
                base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(30),
                scope: None,
                source: None,
                local_addr: None,
                source_rewritten: false,
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                capture_domain: None,
            },
            stop,
        )
        .await
        .expect("plan a direct route")
        .expect("selected member");
    let ServerUdpOutboundKind::Direct {
        binding,
        real_remote,
        ..
    } = plan.outbound_kind
    else {
        panic!("expected a direct route");
    };
    assert_eq!(real_remote, peer);
    ServerDirectUdpBindRequest {
        outbound_index: plan.bucket.outbound_index,
        real_remote,
        binding,
        source: None,
        route_udp_noise: None,
        deadline: Instant::now() + Duration::from_secs(30),
    }
}

async fn late_bind() {
    let peer = receiver().await;
    let stop = CancellationToken::new();
    let (dispatcher, group) = build_group_udp_dispatcher(true, false);
    let stale = planned_binding(&dispatcher, address(&peer), &stop).await;
    assert!(group.select_member("sel", "direct-b").expect("away"));
    assert!(group.select_member("sel", "direct-a").expect("back"));
    let current = planned_binding(&dispatcher, address(&peer), &stop).await;
    assert_eq!(stale.outbound_index, current.outbound_index);
    let old = dispatcher.bind_server_direct_udp_socket(stale, &stop).await;
    let now = dispatcher
        .bind_server_direct_udp_socket(current, &stop)
        .await
        .expect("new generation may bind");
    let lease = now.lease.as_ref().expect("current interruption guard");
    assert!(!lease.is_revoked());
    println!("late_bind accepted={} current_active=true", old.is_ok());
    stop.cancel();
    lease.cancelled().await;
    assert!(matches!(
        old,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
}

#[tokio::test]
async fn a_delayed_bind_cannot_use_a_later_generation_of_the_same_member() {
    tokio::time::timeout(Duration::from_secs(45), late_bind())
        .await
        .expect("delayed bind");
}

async fn same_target() {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial path");
    let network = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (mut dispatcher, group) = build_group_udp_dispatcher(true, false);
    Arc::get_mut(&mut dispatcher)
        .expect("own dispatcher")
        .outbound_platforms = Arc::from([network.clone(), network]);
    let peer = receiver().await;
    let mut writer = Writer::open_from(true, dispatcher, address(&peer)).await;
    let count = || {
        let events = authority.network_causal_events(0, crate::NETWORK_CAUSAL_EXPORT_LIMIT);
        assert!(!events.gap && !events.truncated);
        events
            .events
            .iter()
            .filter(|event| event.kind == crate::NetworkCausalEventKind::LeaseCommitted)
            .count()
    };
    let old = writer.observe(&peer, b"old").await;
    let first = count();
    assert_eq!(first, 1);
    // A fresh plan may reach the old mapping before its observer is polled.
    assert!(group.select_member("sel", "direct-b").expect("away"));
    assert!(group.select_member("sel", "direct-a").expect("back"));
    let current = writer.observe(&peer, b"new").await;
    let next = count();
    println!("returning_member old={old} current={current} leases_committed={next}");
    assert_eq!(
        next,
        first + 1,
        "the old interruptible generation must not carry new traffic"
    );
    assert_eq!(writer.observe(&peer, b"continued").await, current);
    writer.close().await;
    while authority.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn freshly_reselected_member_replaces_a_cancelled_same_target_mapping() {
    tokio::time::timeout(Duration::from_secs(45), same_target())
        .await
        .expect("immediate reuse");
}
