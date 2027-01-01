// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Combine two independently resolved names and a target explicitly rewritten to one of them.
use super::*;
use serde_json::json;

fn named(label: &str, port: u16) -> Destination {
    Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new(label).expect("host")),
        port,
    )
}

async fn mixed(first_rewritten: bool, local_ceiling: bool) {
    let physical = peer().await;
    let other = peer().await;
    let actual = physical.local_addr().expect("shared UDP endpoint");
    let raw = other.local_addr().expect("source tuple for rewrite");
    let a = named("a.test", actual.port());
    let b = named("b.test", actual.port());
    let c = destination(raw);
    let (initial, collision) = if first_rewritten { (&c, &a) } else { (&a, &c) };
    let rules = json!([{"when":{"dstPort":[raw.port()]},"action":{
        "type":"route","outbound":"direct","overrideAddress":"a.test","overridePort":actual.port()
    }}]);
    let (host_cap, ingress_cap) = if local_ceiling { (2, 1) } else { (1, 2) };
    let (mut session, prepared) = Session::open(
        &rules,
        NativeTunUdpNatPolicy::EndpointIndependent,
        host_cap,
        ingress_cap,
        3,
    );
    let (memory, _app) = MemoryPacketIo::pair(1500, 16).expect("memory IO");
    let core = prepared
        .start(memory, TunTcpConfig::default())
        .await
        .expect("local hosts resolver");
    let left = session.upload(initial, 1, &physical).await;
    let second = session.upload(&b, 2, &physical).await;
    assert_ne!(
        left, second,
        "DNS collision still needs disjoint return sockets"
    );
    session.occupancy(1);
    assert_eq!(session.budgets.outbound_sockets.occupied(), 2);
    let denied = session
        .pool
        .send_confirmed(collision.clone(), vec![3])
        .await
        .expect("logical decision");
    assert!(denied.blocked && denied.dropped);
    assert_eq!(session.pool.stats_snapshot().filtered_drops, 1);
    session.occupancy(1);
    assert_eq!(session.budgets.outbound_sockets.occupied(), 2);
    assert_eq!(session.upload(&b, 4, &physical).await, second);
    assert_eq!(session.upload(initial, 5, &physical).await, left);
    session.reply(&physical, second, &b, 4).await;
    session.reply(&physical, left, initial, 1).await;
    let mut openings = 2;
    if !local_ceiling {
        session.budgets.udp_sessions.set_limit(2);
        let right = session.upload(collision, 6, &physical).await;
        assert!(![left, second].contains(&right));
        session.occupancy(2);
        assert_eq!(session.budgets.outbound_sockets.occupied(), 3);
        session.reply(&physical, right, collision, 6).await;
        openings += 1;
    }
    session.reply(&physical, left, initial, 5).await;
    session.reply(&physical, second, &b, 2).await;
    assert_eq!(session.pool.stats_snapshot().filtered_drops, 1);
    let slots = Arc::clone(&session.budgets);
    session.close().await;
    assert_eq!(slots.udp_sessions.occupied(), 0);
    assert_eq!(slots.outbound_sockets.occupied(), 0);
    assert!(core.stop().await.expect("resolver exit").cleanup_clean);
    println!(
        "OBS mixed rewritten_first={first_rewritten} local_cap={local_ceiling} dns_sockets=2 dns_slots=1 denied=1 after_sockets={openings} delayed_originals=ok closed=0"
    );
}

#[tokio::test]
async fn dns_splits_and_explicit_rewrites_in_the_same_pool() {
    for reversed in [false, true] {
        for local in [false, true] {
            tokio::time::timeout(Duration::from_secs(90), mixed(reversed, local))
                .await
                .expect("bounded mixed delivery");
        }
    }
}

async fn no_residue(deny_socket: bool) {
    let active_peer = peer().await;
    let denied_peer = peer().await;
    let next_peer = peer().await;
    let active = destination(active_peer.local_addr().expect("active endpoint"));
    let denied = destination(denied_peer.local_addr().expect("refused endpoint"));
    let other = destination(next_peer.local_addr().expect("compatible endpoint"));
    let rules = json!([
        {"when":{"dstPort":[active.port(),other.port()]},"action":{"type":"route","outbound":"direct","udpTimeoutSecs":60}},
        {"when":{"dstPort":[denied.port()]},"action":{"type":"route","outbound":"direct","udpTimeoutSecs":0}}
    ]);
    let (host, physical) = if deny_socket { (2, 1) } else { (1, 2) };
    let (mut session, _core) = Session::open(
        &rules,
        NativeTunUdpNatPolicy::EndpointIndependent,
        host,
        2,
        physical,
    );
    let first = session.upload(&active, 1, &active_peer).await;
    let old = session.pool.effective_session_idle();
    assert_eq!(old, Some(Duration::from_secs(60)));
    let failed = session.pool.send_confirmed(denied, vec![2]).await;
    if deny_socket {
        assert_eq!(
            failed,
            Err(UdpDispatchError::Platform(
                crate::PlatformNetworkError::OutboundSocketLimit
            ))
        );
    } else {
        let result = failed.expect("logical refusal");
        assert!(result.blocked && result.dropped);
    }
    let changed = session.pool.effective_session_idle();
    session.occupancy(1);
    assert_eq!(session.budgets.outbound_sockets.occupied(), 1);
    let compatible = session
        .pool
        .send_confirmed(other.clone(), vec![3])
        .await
        .expect("compatible upload");
    if !compatible.blocked {
        let mut data = [0; 8];
        let (n, from) = next_peer
            .recv_from(&mut data)
            .await
            .expect("third received");
        assert_eq!((from, &data[..n]), (first, &[3][..]));
        session.reply(&next_peer, from, &other, 3).await;
    }
    assert_eq!(session.upload(&active, 4, &active_peer).await, first);
    session.reply(&active_peer, first, &active, 4).await;
    session.reply(&active_peer, first, &active, 1).await;
    let drops = session.pool.stats_snapshot().filtered_drops;
    session.occupancy(1);
    let budgets = Arc::clone(&session.budgets);
    session.close().await;
    assert_eq!(
        (
            budgets.udp_sessions.occupied(),
            budgets.outbound_sockets.occupied()
        ),
        (0, 0)
    );
    println!(
        "OBS refused physical={deny_socket} old_idle={old:?} new_idle={changed:?} compatible_blocked={} existing=ok drops={drops} closed=0",
        compatible.blocked
    );
    assert_eq!(
        (changed, compatible.blocked),
        (old, false),
        "an unopened mapping polluted idle or destination accounting"
    );
}

#[tokio::test]
async fn logical_denial_keeps_idle_and_destination_headroom() {
    tokio::time::timeout(Duration::from_secs(60), no_residue(false))
        .await
        .expect("bounded session refusal");
}

#[tokio::test]
async fn a_physical_refusal_before_binding_does_not_consume_headroom() {
    tokio::time::timeout(Duration::from_secs(60), no_residue(true))
        .await
        .expect("bounded bind refusal");
}
