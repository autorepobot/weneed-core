// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pending direct writes and per-socket group lifetimes.
use super::*;
use weneed_protocols::udp_association::{DirectFullConeWriterState, UdpFullConeWriterRuntimeExt};

#[path = "udp_group_binding.rs"]
mod membership;
#[path = "udp_retirement_checks.rs"]
mod retirement;

async fn gated_state(
    network: &NetworkAuthority,
    first: &UdpSocket,
) -> Arc<DirectFullConeWriterState> {
    let Writer::Full(open) = Writer::open(false, network, address(first)).await else {
        panic!("expected a full cone");
    };
    let mut state = open.writer.direct_writer_handle().expect("direct writer");
    drop(open);
    // A disabled prefix sender emits nothing. Its mutex provides a barrier
    // after socket selection, without changing the production send path.
    Arc::get_mut(&mut state).expect("unique writer").udp_noise = Some(tokio::sync::Mutex::new(
        weneed_platform_net::anti_dpi::UdpNoiseSender::new(Arc::new(
            weneed_routing_core::UdpNoisePlan::disabled(),
        )),
    ));
    state
}

async fn read_from(receiver: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = [0; 32];
    let (size, source) = receiver
        .recv_from(&mut bytes)
        .await
        .expect("loopback datagram");
    (bytes[..size].to_vec(), source)
}

async fn wait_until_selected<F: std::future::Future>(
    mut write: std::pin::Pin<&mut F>,
    state: &DirectFullConeWriterState,
    expected: usize,
) {
    std::future::poll_fn(|cx| {
        assert!(
            write.as_mut().poll(cx).is_pending(),
            "write must be gated after selection"
        );
        if state
            .table
            .lock()
            .expect("send registry")
            .registered_sockets()
            == expected
        {
            std::task::Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

async fn concurrent_writes() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let first = receiver().await;
    let second = receiver().await;
    let state = gated_state(&network, &first).await;
    state
        .send_to(b"first", address(&first))
        .await
        .expect("initial write");
    let (_, source) = read_from(&first).await;
    network
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("other path");
    let gate = state.udp_noise.as_ref().expect("gate").lock().await;
    let mut pending = Box::pin(state.send_to(b"pending", address(&second)));
    wait_until_selected(pending.as_mut(), &state, 2).await;
    assert_eq!(network.snapshot().active_leases, 2);
    network
        .apply_snapshot(snapshot(Some(1), 3))
        .expect("first path again");
    let mut simultaneous = Box::pin(state.send_to(b"concurrent", address(&second)));
    wait_until_selected(simultaneous.as_mut(), &state, 2).await;
    drop(gate);
    let (a, b) = tokio::join!(pending, simultaneous);
    a.expect("first writer after re-selection");
    b.expect("second writer after re-selection");
    let (one, left) = read_from(&second).await;
    let (two, right) = read_from(&second).await;
    assert_eq!(
        (left, right),
        (source, source),
        "both writers must agree on the first published endpoint"
    );
    let mut received = [one, two];
    received.sort();
    assert_eq!(received, [b"concurrent".to_vec(), b"pending".to_vec()]);
    let gate = state.udp_noise.as_ref().expect("gate").lock().await;
    let mut established = Box::pin(state.send_to(b"continued", address(&second)));
    wait_until_selected(established.as_mut(), &state, 2).await;
    network
        .apply_snapshot(snapshot(Some(2), 4))
        .expect("switch after publication");
    drop(gate);
    established.await.expect("old mapping continues");
    assert_eq!(read_from(&second).await, (b"continued".to_vec(), source));
    state.close().await.expect("close writer");
    assert_eq!(network.snapshot().active_leases, 0);
    println!(
        "concurrent first_selected_then_changed=true both_payloads=true same_peer=true continued=true leases=0"
    );
}

#[tokio::test]
async fn competing_first_writes_and_established_traffic_use_different_admission_rules() {
    tokio::time::timeout(Duration::from_secs(45), concurrent_writes())
        .await
        .expect("concurrent mapping deadline");
}

async fn revoke_waiting_writer() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let first = receiver().await;
    let other = receiver().await;
    let state = gated_state(&network, &first).await;
    state
        .send_to(b"live", address(&first))
        .await
        .expect("first write");
    let (_, original) = read_from(&first).await;
    network
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("second path");
    let gate = state.udp_noise.as_ref().expect("gate").lock().await;
    let mut pending = Box::pin(state.send_to(b"unconfirmed", address(&other)));
    wait_until_selected(pending.as_mut(), &state, 2).await;
    let mut expired = snapshot(Some(1), 3);
    expired.paths.truncate(1);
    network
        .apply_snapshot(expired)
        .expect("withdraw second binding");
    let reason = pending
        .await
        .expect_err("revoked sender must stop before the gate opens");
    assert!(matches!(
        reason,
        UdpDispatchError::Platform(crate::PlatformNetworkError::Cancelled)
    ));
    drop(gate);
    state
        .send_to(b"continued", address(&first))
        .await
        .expect("still active");
    assert_eq!(read_from(&first).await, (b"continued".to_vec(), original));
    state
        .send_to(b"fresh", address(&other))
        .await
        .expect("new route");
    assert_eq!(read_from(&other).await, (b"fresh".to_vec(), original));
    state.close().await.expect("release all sockets");
    assert_eq!(network.snapshot().active_leases, 0);
}

#[tokio::test]
async fn a_revoked_first_writer_returns_even_while_the_prefix_lock_stays_held() {
    tokio::time::timeout(Duration::from_secs(30), revoke_waiting_writer())
        .await
        .expect("revocation must wake a pending writer");
}

async fn pending_slot() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial route");
    let first = receiver().await;
    let state = gated_state(&network, &first).await;
    state
        .send_to(b"live", address(&first))
        .await
        .expect("first write");
    let (_, original) = read_from(&first).await;
    let mut owners = Vec::new();
    for id in 2..=LIMIT {
        change(&network, id, 2, id);
        let target = receiver().await;
        state
            .send_to(b"other", address(&target))
            .await
            .expect("active isolation");
        let reply = read_from(&target).await;
        owners.push((target, reply.1));
    }
    let gate = state.udp_noise.as_ref().expect("gate").lock().await;
    let in_flight = receiver().await;
    change(&network, LIMIT + 1, 2, LIMIT + 1);
    let mut send = Box::pin(state.send_to(b"unpublished", address(&in_flight)));
    wait_until_selected(send.as_mut(), &state, 33).await;
    let blocked = receiver().await;
    change(&network, LIMIT + 2, 2, LIMIT + 2);
    let denied = state
        .send_to(b"denied", address(&blocked))
        .await
        .expect_err("all slots busy");
    assert!(matches!(
        denied,
        UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit)
    ));
    drop(send);
    drop(gate);
    state
        .send_to(b"released", address(&blocked))
        .await
        .expect("recover vacant slot");
    assert_eq!(read_from(&blocked).await.0, b"released");
    assert_eq!(
        in_flight
            .try_recv(&mut [0; 32])
            .expect_err("unsubmitted probe")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (peer, src) in &owners {
        state
            .send_to(b"still-live", address(peer))
            .await
            .expect("old slot");
        assert_eq!(read_from(peer).await, (b"still-live".to_vec(), *src));
    }
    state
        .send_to(b"alive", address(&first))
        .await
        .expect("original");
    assert_eq!(read_from(&first).await, (b"alive".to_vec(), original));
    state.close().await.expect("close writer");
    while network.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
    println!("pending kept_while_busy=true reclaimed_on_drop=true old_bindings=32 leases=0");
}

#[tokio::test]
async fn a_pending_first_write_cannot_be_evicted_but_an_abandoned_one_can() {
    tokio::time::timeout(Duration::from_secs(90), pending_slot())
        .await
        .expect("bounded slot pressure");
}

async fn watch_tasks() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("active network");
    let peer = receiver().await;
    let dispatcher = direct(&network, address(&peer).port());
    let signal = CancellationToken::new();
    let group = crate::outbound_group::GroupCancellation::from_tokens(vec![signal.clone()])
        .expect("group token");
    let owner = Arc::new(group);
    let request = || ServerDirectUdpBindRequest {
        outbound_index: 0,
        real_remote: address(&peer),
        binding: ServerDirectUdpBinding {
            egress: weneed_platform_net::platform_network::UdpEgressBinding::default(),
            group_cancel: Some(Arc::clone(&owner)),
        },
        source: None,
        route_udp_noise: None,
        deadline: Instant::now() + Duration::from_secs(30),
    };
    let metrics = tokio::runtime::Handle::current().metrics();
    let idle = metrics.num_alive_tasks();
    let end_first = CancellationToken::new();
    let first = dispatcher
        .bind_server_direct_udp_socket(request(), &end_first)
        .await
        .expect("first group socket");
    let end_next = CancellationToken::new();
    let next = dispatcher
        .bind_server_direct_udp_socket(request(), &end_next)
        .await
        .expect("sibling group socket");
    assert_eq!(network.snapshot().active_leases, 2);
    let origin = first.lease.as_ref().expect("original physical lease");
    network
        .with_path_lease_admission(origin, || ())
        .expect("physical owner");
    let detached = origin.cancellation_token();
    drop(first);
    assert_eq!(
        network.snapshot().active_leases,
        1,
        "task retained its socket"
    );
    end_first.cancel();
    detached.cancelled().await;
    while metrics.num_alive_tasks() != idle + 1 {
        tokio::task::yield_now().await;
    }
    let remaining = next.lease.as_ref().expect("remaining lease");
    network
        .with_path_lease_admission(remaining, || ())
        .expect("sibling still valid");
    signal.cancel();
    remaining.cancelled().await;
    drop(next);
    while metrics.num_alive_tasks() != idle {
        tokio::task::yield_now().await;
    }
    assert_eq!(network.snapshot().active_leases, 0);
    assert!(
        network.begin_candidate().is_ok(),
        "the authority belongs to the whole host"
    );
    println!("observers socket_close=1 group_cancel=0 sibling_retained=true leases=0");
}

#[tokio::test]
async fn per_socket_monitors_return_without_stopping_the_shared_authority() {
    tokio::time::timeout(Duration::from_secs(45), watch_tasks())
        .await
        .expect("bounded observer lifetime");
}

async fn change_group_member() {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("active network");
    let platform = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (mut dispatcher, group) = build_group_udp_dispatcher(true, false);
    Arc::get_mut(&mut dispatcher)
        .expect("own dispatcher")
        .outbound_platforms = Arc::from([platform.clone(), platform]);
    let peer = receiver().await;
    let mut writer = Writer::open_from(true, dispatcher, address(&peer)).await;
    let first = writer.observe(&peer, b"initial member").await;
    let Writer::Server(pool) = &writer else {
        panic!("expected adaptive server pool");
    };
    assert_eq!(authority.snapshot().active_leases, 1);
    assert_eq!(pool.stats_snapshot().active_direct_sockets, 1);
    assert_eq!(pool.stats_snapshot().active_reader_tasks, 1);
    assert!(
        group
            .select_member("sel", "direct-b")
            .expect("select other member")
    );
    let retired = tokio::time::timeout(Duration::from_secs(15), async {
        let mut refresh = tokio::time::interval(Duration::from_millis(20));
        loop {
            let stats = pool.stats_snapshot();
            if stats.active_direct_sockets == 0
                && stats.active_reader_tasks == 0
                && authority.snapshot().active_leases == 0
            {
                return;
            }
            refresh.tick().await;
        }
    })
    .await;
    let stats = pool.stats_snapshot();
    let outstanding = authority.snapshot().active_leases;
    println!("member before={first} idle={stats:?} outstanding={outstanding}");
    let second = writer.observe(&peer, b"new member").await;
    assert_eq!(second.ip(), IpAddr::V4(FIRST));
    writer.close().await;
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(
        retired.is_ok(),
        "revoked idle socket retained before sending to its replacement: {stats:?}, leases={outstanding}"
    );
}

#[tokio::test]
async fn interrupt_existing_releases_an_idle_member_before_another_datagram() {
    tokio::time::timeout(Duration::from_secs(45), change_group_member())
        .await
        .expect("bounded idle member handoff");
}

async fn replace_unused_member_socket() {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first network");
    let platform = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (mut dispatcher, _group) = build_group_udp_dispatcher(true, false);
    Arc::get_mut(&mut dispatcher)
        .expect("own dispatcher")
        .outbound_platforms = Arc::from([platform.clone(), platform]);
    let first = receiver().await;
    let mut writer = Writer::open_from(true, dispatcher, address(&first)).await;
    let origin = writer.observe(&first, b"established").await;
    let metrics = tokio::runtime::Handle::current().metrics();
    let steady = metrics.num_alive_tasks();
    let mut held = Vec::new();
    let invalid = vec![65; 65_535];
    for id in 2..=LIMIT + 3 {
        change(&authority, id, 2, id);
        let peer = receiver().await;
        let reason = writer
            .send(address(&peer), &invalid)
            .await
            .expect_err("oversized IPv4 datagram");
        assert!(matches!(reason, UdpDispatchError::Io(_)));
        held.push(peer);
    }
    change(&authority, LIMIT + 4, 2, LIMIT + 4);
    let second = receiver().await;
    let next = writer.observe(&second, b"successful first write").await;
    assert_eq!(next.ip(), IpAddr::V4(SECOND));
    assert_ne!(origin, next);
    assert_eq!(writer.observe(&first, b"uninterrupted").await, origin);
    let Writer::Server(pool) = &writer else {
        panic!("expected an adaptive pool");
    };
    // The original socket and the new one each have a reader and a group
    // observer. End neither the selected group nor the owning session.
    let retired = tokio::time::timeout(Duration::from_secs(20), async {
        let mut check = tokio::time::interval(Duration::from_millis(20));
        loop {
            let stats = pool.stats_snapshot();
            if stats.active_direct_sockets == 2
                && stats.active_reader_tasks == 2
                && authority.snapshot().active_leases == 2
                && metrics.num_alive_tasks() == steady + 2
            {
                return;
            }
            check.tick().await;
        }
    })
    .await;
    let stats = pool.stats_snapshot();
    let active = metrics.num_alive_tasks();
    let leases = authority.snapshot().active_leases;
    println!(
        "abandoned={} stable={steady} now={active} leases={leases} pool={stats:?}",
        held.len()
    );
    writer.close().await;
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(
        retired.is_ok(),
        "removed sockets retained resources: {active} tasks, {leases} leases, {stats:?}"
    );
}

#[tokio::test]
async fn removing_one_unused_group_socket_also_releases_its_monitor() {
    tokio::time::timeout(Duration::from_secs(90), replace_unused_member_socket())
        .await
        .expect("unused group socket cleanup");
}
