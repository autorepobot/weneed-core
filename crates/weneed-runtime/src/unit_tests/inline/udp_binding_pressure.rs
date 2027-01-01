// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stress eligibility separately from the configured isolation limit.
use super::*;

#[path = "udp_binding_lifecycle.rs"]
mod lifetime;
#[path = "udp_reply_identity.rs"]
mod reply;

const LIMIT: u64 = 32;

async fn receiver() -> UdpSocket {
    UdpSocket::bind((FIRST, 0))
        .await
        .expect("held UDP receiver")
}

fn change(network: &NetworkAuthority, selected: u64, oldest: u64, sequence: u64) {
    let mut state = snapshot(Some(selected), sequence);
    state.paths.truncate(1);
    state
        .paths
        .extend((oldest..=selected).map(|id| NetworkPath::new(PathId(id), Some(SECOND.into()))));
    network.apply_snapshot(state).expect("new source selection");
}

async fn pressure(server: bool, never_published: bool) {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial route");
    let first = receiver().await;
    let mut writer = Writer::open(server, &network, address(&first)).await;
    let original = writer.observe(&first, b"retained").await;
    let mut held = Vec::new();
    let too_long = vec![1; 65_535];
    for id in 2..=LIMIT + 6 {
        change(&network, id, if never_published { 2 } else { id }, id);
        let peer = receiver().await;
        if never_published {
            let err = writer
                .send(address(&peer), &too_long)
                .await
                .expect_err("IPv4 payload is too large");
            assert!(
                matches!(err, UdpDispatchError::Io(_)),
                "first send at path {id}: {err:?}"
            );
        } else {
            let actual = writer.observe(&peer, b"valid").await;
            assert_eq!(actual.ip(), IpAddr::V4(SECOND), "path {id}");
        }
        held.push(peer);
    }
    let last = receiver().await;
    let accepted = writer.observe(&last, b"final").await;
    assert_eq!(accepted.ip(), IpAddr::V4(SECOND));
    assert_eq!(writer.observe(&first, b"old").await, original);
    writer.close().await;
    while network.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
    println!(
        "reclamation server={server} unsubmitted={never_published} transitions={} old_preserved=true final_selected=true leases=0",
        held.len()
    );
}

#[tokio::test]
async fn expired_server_slots_do_not_consume_the_isolation_limit() {
    tokio::time::timeout(Duration::from_secs(90), pressure(true, false))
        .await
        .expect("server retirement");
}

#[tokio::test]
async fn expired_full_cone_slots_do_not_consume_the_isolation_limit() {
    tokio::time::timeout(Duration::from_secs(90), pressure(false, false))
        .await
        .expect("full-cone retirement");
}

#[tokio::test]
async fn rejected_server_writes_do_not_consume_the_isolation_limit() {
    tokio::time::timeout(Duration::from_secs(90), pressure(true, true))
        .await
        .expect("server failures");
}

#[tokio::test]
async fn rejected_full_cone_writes_do_not_consume_the_isolation_limit() {
    tokio::time::timeout(Duration::from_secs(90), pressure(false, true))
        .await
        .expect("full-cone failures");
}

async fn withdraw_idle_secondary(server: bool) {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let first = receiver().await;
    let other = receiver().await;
    let mut writer = Writer::open(server, &authority, address(&first)).await;
    let original = writer.observe(&first, b"existing").await;
    authority
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("select a second path");
    let secondary = writer.observe(&other, b"other").await;
    assert_ne!(secondary, original);
    assert_eq!(authority.snapshot().active_leases, 2);
    if let Writer::Full(active) = &mut writer {
        assert_eq!(other.send_to(b"second", secondary).await.expect("reply"), 6);
        let received = active.reader.recv_from().await.expect("second live reply");
        assert_eq!(received.source, address(&other));
        assert_eq!(received.payload, b"second");
    }
    let mut only_first = snapshot(Some(1), 3);
    only_first.paths.truncate(1);
    let outcome = authority
        .apply_snapshot(only_first)
        .expect("withdraw second path");
    assert!(outcome.invalidated_paths.contains(&PathId(2)));
    assert_eq!(writer.observe(&first, b"existing again").await, original);
    // No subsequent bind, inbound traffic or association close can drive cleanup.
    let released = tokio::time::timeout(Duration::from_secs(15), async {
        while authority.snapshot().active_leases > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok();
    let before_close = authority.snapshot().active_leases;
    assert_eq!(writer.observe(&first, b"last").await, original);
    if let Writer::Full(active) = &mut writer {
        assert_eq!(first.send_to(b"first", original).await.expect("reply"), 5);
        let received = active.reader.recv_from().await.expect("original reply");
        assert_eq!(received.source, address(&first));
        assert_eq!(received.payload, b"first");
    }
    writer.close().await;
    while authority.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
    println!("withdrawn server={server} held={before_close} original_preserved=true remaining=0");
    assert!(
        released && before_close == 1,
        "withdrawn idle path pinned until close: {before_close}"
    );
}

#[tokio::test]
async fn a_withdrawn_secondary_server_socket_retires_without_another_bind() {
    tokio::time::timeout(Duration::from_secs(60), withdraw_idle_secondary(true))
        .await
        .expect("server withdrawal");
}

#[tokio::test]
async fn a_withdrawn_secondary_full_cone_socket_retires_without_another_bind() {
    tokio::time::timeout(Duration::from_secs(60), withdraw_idle_secondary(false))
        .await
        .expect("association withdrawal");
}

async fn active_limit(server: bool) {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial path");
    let first = receiver().await;
    let mut writer = Writer::open(server, &network, address(&first)).await;
    let before = writer.observe(&first, b"primary").await;
    let mut held = Vec::new();
    for id in 2..=LIMIT + 1 {
        change(&network, id, 2, id);
        let peer = receiver().await;
        let origin = writer.observe(&peer, b"active").await;
        assert_eq!(origin.ip(), IpAddr::V4(SECOND));
        held.push((peer, origin));
    }
    assert_eq!(network.snapshot().active_leases, 33);
    change(&network, LIMIT + 2, 2, LIMIT + 2);
    let pending = receiver().await;
    let denied = writer
        .send(address(&pending), b"not submitted")
        .await
        .expect_err("all slots are live");
    assert!(
        matches!(
            denied,
            UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit)
        ),
        "unexpected capacity failure: {denied:?}"
    );
    for (peer, from) in &held {
        assert_eq!(writer.observe(peer, b"retained").await, *from);
    }
    change(&network, LIMIT + 2, 3, LIMIT + 3);
    let source = writer.observe(&pending, b"after release").await;
    assert_eq!(source.ip(), IpAddr::V4(SECOND));
    assert_eq!(writer.observe(&first, b"still here").await, before);
    writer.close().await;
    while network.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
    println!(
        "capacity server={server} all_live=33 refused=true recovered=true original=true leases=0"
    );
}

#[tokio::test]
async fn server_limits_only_admit_a_new_flow_after_one_slot_retires() {
    tokio::time::timeout(Duration::from_secs(90), active_limit(true))
        .await
        .expect("server capacity");
}

#[tokio::test]
async fn full_cone_limits_only_admit_a_new_flow_after_one_slot_retires() {
    tokio::time::timeout(Duration::from_secs(90), active_limit(false))
        .await
        .expect("full-cone capacity");
}

async fn equivalent(server: bool, explicit: bool) {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial path");
    let first = receiver().await;
    let dispatcher = configured(
        &network,
        address(&first).port(),
        explicit,
        Arc::new(RequirePath),
    );
    let mut writer = Writer::open_from(server, dispatcher, address(&first)).await;
    let original = writer.observe(&first, b"original").await;
    let mut held = Vec::new();
    for seq in 2..=5 {
        let mut next = snapshot(Some(1), seq);
        if seq >= 3 {
            next.resolver_view = 101;
        }
        if seq == 2 || seq == 3 {
            next.paths[0] = NetworkPath::new(PathId(1), Some(FIRST.into()))
                .with_additional_local_addresses(vec![ALIAS.into()]);
        } else if seq == 5 && explicit {
            next.paths[0] = NetworkPath::new(PathId(1), Some(ALIAS.into()))
                .with_additional_local_addresses(vec![FIRST.into()]);
        }
        network.apply_snapshot(next).expect("retained source");
        let peer = receiver().await;
        assert_eq!(
            writer.observe(&peer, b"same").await,
            original,
            "revision {seq} explicit={explicit}"
        );
        held.push(peer);
    }
    assert_eq!(network.snapshot().active_leases, 1);
    writer.close().await;
    assert_eq!(network.snapshot().active_leases, 0);
    println!("equivalent server={server} explicit={explicit} shared=true leases=0");
}

#[tokio::test]
async fn additional_addresses_and_resolver_changes_preserve_a_usable_socket() {
    for server in [true, false] {
        for explicit in [true, false] {
            tokio::time::timeout(Duration::from_secs(45), equivalent(server, explicit))
                .await
                .expect("equivalent path");
        }
    }
}

async fn unavailable(server: bool) {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial route");
    network.set_selection_knowledge_required(true);
    let first = receiver().await;
    let target = receiver().await;
    let mut writer = Writer::open(server, &network, address(&first)).await;
    let old = writer.observe(&first, b"old").await;
    network
        .note_source_error(crate::NetworkSourceError::Unknown)
        .expect("unknown route");
    assert_eq!(writer.observe(&first, b"same").await, old);
    let error = writer
        .send(address(&target), b"blocked")
        .await
        .expect_err("new flows require admission");
    let cause = crate::PlatformNetworkError::NetworkAdmission(
        crate::NetworkAdmissionError::Source(crate::NetworkSourceError::Unknown),
    );
    let expected = if server {
        UdpDispatchError::Dispatch(TcpDispatchError::Platform(cause))
    } else {
        UdpDispatchError::Platform(cause)
    };
    assert_eq!(error, expected, "wrong rejection for server={server}");
    network
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("selection restored");
    assert_eq!(
        writer.observe(&target, b"retry").await.ip(),
        IpAddr::V4(SECOND)
    );
    assert_eq!(writer.observe(&first, b"unchanged").await, old);
    writer.close().await;
    assert_eq!(network.snapshot().active_leases, 0);
    println!("knowledge server={server} denied=true resumed=true old_preserved=true leases=0");
}

#[tokio::test]
async fn unknown_selection_blocks_only_new_mappings() {
    for server in [true, false] {
        tokio::time::timeout(Duration::from_secs(45), unavailable(server))
            .await
            .expect("knowledge gate");
    }
}

#[test]
fn a_fixed_interface_is_not_replaced_by_route_selection() {
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};
    let platform = permissive_platform().with_outbound_dial(OutboundDialConfig {
        bind_interface: Some("synthetic-fixed".into()),
        ..Default::default()
    });
    let route = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Wifi])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let binding = platform
        .udp_egress_selector(Some(&route))
        .select(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), Some(FIRST.into()))
        .expect("fixed binding");
    assert_eq!(
        binding
            .platform(&platform)
            .outbound_dial()
            .and_then(|dial| dial.bind_interface.as_deref()),
        Some("synthetic-fixed")
    );
    assert_eq!(binding.source(), Some(IpAddr::V4(FIRST)));
}
