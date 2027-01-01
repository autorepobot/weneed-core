// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinguish an effective-destination charge from the two required reply identities.
use super::*;

async fn wg(kind: Translation, reverse: bool, destinations: u32, sessions: usize) {
    let mut peer = Receiver::new().await;
    let mut cfg = wireguard::configured(&peer, kind, sessions);
    cfg["general"]["limits"] =
        serde_json::json!({"maxUdpDestinationsPerSession":destinations,"maxUdpSessions":sessions});
    let prepared = prepare(&cfg);
    let (input, wire) = kind.endpoints();
    let i = usize::from(reverse);
    let j = 1 - i;
    let source = SocketAddr::from(([10, 11, 12, 2], 41104));
    let mut app = wireguard::start_with(
        &prepared,
        source,
        input[i],
        prepared.bundle.udp.clone().expect("dispatcher"),
    );
    let budget = &prepared.bundle.resource_budgets.udp_sessions;
    app.submit(input[i], vec![1]).await;
    let first = peer.packet().await;
    assert_eq!((ip_header(&first.0), first.0[10]), (wire[i], 1));
    app.submit(input[j], vec![2]).await;
    let second = tokio::select! {
        entry=peer.packet()=>Some(entry),
        ()=async{while app.refusals()==0 {tokio::task::yield_now().await}}=>None,
    };
    let mut pending = vec![(i, first.clone())];
    if let Some(packet) = &second {
        assert_eq!((ip_header(&packet.0), packet.0[10]), (wire[j], 2));
        assert_eq!(packet.1 != first.1, wire[i] == wire[j]);
        pending.push((j, packet.clone()));
    }
    app.submit(input[i], vec![3]).await;
    let last = peer.packet().await;
    assert_eq!((last.1, last.0[10]), (first.1, 3));
    pending.push((i, last));
    for (p, (body, sender)) in pending.into_iter().rev() {
        assert_eq!(
            peer.replies
                .send_to(&body, sender)
                .await
                .expect("controlled reply"),
            body.len()
        );
        assert_eq!(app.reply().await, (input[p], source, vec![body[10]]));
    }
    let live = budget.occupied();
    let denied = app.refusals();
    app.finish().await;
    assert_eq!(budget.occupied(), 0);
    println!(
        "OBS wg_effective kind={kind:?} reversed={reverse} destinations={destinations} sessions={sessions} collision={} received={} live={live} refused={denied} final=0",
        wire[i] == wire[j],
        second.is_some()
    );
    let required = if wire[i] == wire[j] {
        sessions >= 2
    } else {
        destinations >= 2
    };
    assert_eq!(
        second.is_some(),
        required,
        "distinct original targets can select one effective destination"
    );
    assert_eq!(denied, u32::from(!required));
}

async fn tun() {
    let mut peer = Receiver::new().await;
    let kind = Translation::Colliding;
    let mut cfg = configuration(&peer, kind, 2);
    cfg["general"]["limits"] =
        serde_json::json!({"maxUdpDestinationsPerSession":1,"maxUdpSessions":2});
    let (raw, wire) = kind.endpoints();
    let prepared = prepare(&cfg);
    let (io, mut app) = MemoryPacketIo::pair(1500, 16).expect("memory pair");
    let core = prepared
        .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .expect("memory core");
    let source = SocketAddr::from(([172, 19, 0, 2], 41030));
    let mut sent = Vec::new();
    for index in [0usize, 1] {
        upload(
            &mut app,
            source,
            raw[index],
            &[u8::try_from(index).expect("index")],
        );
        let (body, from) = tokio::select! {
            packet=peer.packet()=>packet,
            ()=async{while core.udp_snapshot().capacity_drops==0 {tokio::task::yield_now().await}}=>panic!("unexpected cap"),
        };
        assert_eq!(ip_header(&body), wire[index]);
        sent.push((index, body, from));
    }
    assert_ne!(sent[0].2, sent[1].2);
    for (index, body, from) in sent.into_iter().rev() {
        assert_eq!(
            peer.replies.send_to(&body, from).await.expect("loopback"),
            body.len()
        );
        let returned = download(&mut app).await;
        assert_eq!(
            (returned.source, returned.destination, returned.payload),
            (raw[index], source, vec![body[10]])
        );
    }
    let snapshot = core.udp_snapshot();
    let stopped = core.stop().await.expect("clean shutdown");
    assert!(stopped.cleanup_clean);
    assert_eq!(snapshot.capacity_drops, 0);
    assert_eq!(snapshot.peak_sessions, 2);
    println!(
        "OBS tun_effective collision=true destinations=1 sessions=2 delivered=2 restored=2 clean=true"
    );
}

#[tokio::test]
async fn a_single_effective_target_can_have_two_independent_tun_owners() {
    tokio::time::timeout(Duration::from_secs(60), tun())
        .await
        .expect("bounded memory case");
}

macro_rules! check_peer {
    ($name:ident,$kind:ident,$reverse:literal,$destinations:literal,$sessions:literal) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(
                Duration::from_secs(60),
                wg(Translation::$kind, $reverse, $destinations, $sessions),
            )
            .await
            .expect("bounded peer case");
        }
    };
}

check_peer!(same_wire_destination_forward, Colliding, false, 1, 2);
check_peer!(same_wire_destination_reverse, Colliding, true, 1, 2);
check_peer!(mixed_destination_forward, Alias, false, 1, 2);
check_peer!(mixed_destination_reverse, Alias, true, 1, 2);
check_peer!(enough_both_credits, Colliding, false, 2, 2);
check_peer!(no_extra_session, Colliding, false, 2, 1);
check_peer!(
    no_room_for_a_second_effective_destination,
    Original,
    false,
    1,
    2
);
