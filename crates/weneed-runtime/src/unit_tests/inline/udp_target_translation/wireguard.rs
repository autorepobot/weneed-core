// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The accepted flow is synthetic. Routing, admission, packet submission,
//! the SOCKS association and the return path all run on the actual endpoint.
use super::*;
use base64ct::{Base64, Encoding};
use weneed_protocols::wireguard::{
    WgSecretKey, WireguardStartServices, endpoint_runtime::udp_test_support::DatagramHarness,
};

pub(super) fn configured(peer: &Receiver, kind: Translation, limit: usize) -> serde_json::Value {
    let key = WgSecretKey::generate().expect("test endpoint");
    let remote = WgSecretKey::generate().expect("test peer");
    let mut config = configuration(peer, kind, limit);
    config["endpoints"] = serde_json::json!([{
        "type":"wireguard","tag":"memory-peer",
        "settings":{
            "privateKey":Base64::encode_string(key.as_bytes()),
            "listen":[{"address":"127.0.0.1","port":peer.listener.local_addr().expect("port").port()}],
            "address":["10.11.12.1/24"], "acceptInbound":true,
            "peers":[{"name":"client","allowedIps":["10.11.12.2/32"],
                "publicKey":Base64::encode_string(&remote.public_key().expect("peer public key"))}],
            "udpNat":{"maxSessions":limit}
        }
    }]);
    config
}

fn start(prepared: &PreparedTunCore, source: SocketAddr, initial: SocketAddr) -> DatagramHarness {
    start_with(
        prepared,
        source,
        initial,
        prepared.bundle.udp.clone().expect("UDP dispatcher"),
    )
}

pub(super) fn start_with(
    prepared: &PreparedTunCore,
    source: SocketAddr,
    initial: SocketAddr,
    dispatcher: Arc<dyn weneed_protocols::udp_hooks::UdpDispatcher>,
) -> DatagramHarness {
    let bundle = &prepared.bundle;
    let endpoint = Arc::clone(
        bundle
            .wireguard_endpoints
            .get("memory-peer")
            .expect("endpoint"),
    );
    let services = WireguardStartServices {
        tcp_dispatcher: Arc::clone(&bundle.dispatcher),
        udp_dispatcher: Some(dispatcher),
        dns_hijack: None,
        icmp_router: Arc::clone(&bundle.icmp_router),
        outbound_tags: Arc::clone(&bundle.outbound_tags),
    };
    DatagramHarness::start(endpoint, services, source, initial)
}

async fn exchange(kind: Translation, reversed: bool, deny_collision: bool) {
    let mut peer = Receiver::new().await;
    let (raw, expected) = kind.endpoints();
    let limit = if expected[0] == expected[1] && !deny_collision {
        2usize
    } else {
        1
    };
    let mut cfg = configured(&peer, kind, limit);
    if deny_collision {
        cfg["general"]["limits"] = serde_json::json!({"maxUdpDestinationsPerSession":2});
    }
    let prepared = prepare(&cfg);
    let source = SocketAddr::from(([10, 11, 12, 2], 41100));
    let order = if reversed { [1, 0] } else { [0, 1] };
    let mut app = start(&prepared, source, raw[order[0]]);
    let budgets = &prepared.bundle.resource_budgets.udp_sessions;
    let mut origins = [None, None];
    for pass in 0..2u8 {
        let mut responses = Vec::new();
        for (position, &i) in order.iter().enumerate() {
            let byte = pass * 2 + u8::try_from(i).expect("ordinal");
            app.submit(raw[i], vec![byte]).await;
            if deny_collision && position == 1 {
                let required = u32::from(pass) + 1;
                tokio::select! {
                    packet = peer.packet() => panic!("unexpected second upload: {packet:?}"),
                    () = async {
                        while app.refusals() < required { tokio::task::yield_now().await; }
                    } => {}
                }
                continue;
            }
            let (wire, origin) = peer.packet().await;
            assert_eq!(wire[10], byte);
            let selected = SocketAddr::from((
                [wire[4], wire[5], wire[6], wire[7]],
                u16::from_be_bytes([wire[8], wire[9]]),
            ));
            assert_eq!(
                selected, expected[i],
                "{kind:?} reverse={reversed} target={i}"
            );
            assert_eq!(*origins[i].get_or_insert(origin), origin);
            responses.push((wire, origin, i));
        }
        assert_eq!(peer.holders.len(), limit, "{kind:?} reverse={reversed}");
        assert_eq!(
            budgets.occupied(),
            u32::try_from(limit).expect("bounded session count")
        );
        for (wire, origin, i) in responses.into_iter().rev() {
            assert_eq!(
                peer.replies.send_to(&wire, origin).await.expect("echo"),
                wire.len()
            );
            assert_eq!(app.reply().await, (raw[i], source, vec![wire[10]]));
        }
    }
    assert_eq!(app.refusals(), if deny_collision { 2 } else { 0 });
    if deny_collision {
        let other = SocketAddr::from(([192, 0, 2, 215], 6331));
        app.submit(other, vec![9]).await;
        let (wire, origin) = peer.packet().await;
        assert_eq!(ip_header(&wire), other);
        assert_eq!(Some(origin), origins[order[0]]);
        assert_eq!(
            peer.replies
                .send_to(&wire, origin)
                .await
                .expect("unrelated reply"),
            wire.len()
        );
        assert_eq!(app.reply().await, (other, source, vec![9]));
        assert_eq!(app.refusals(), 2);
    } else {
        assert_eq!(origins[0] == origins[1], limit == 1);
    }
    app.finish().await;
    assert_eq!(budgets.occupied(), 0);
}

async fn both(kind: Translation, deny: bool) {
    for reversed in [false, true] {
        tokio::time::timeout(Duration::from_secs(45), exchange(kind, reversed, deny))
            .await
            .unwrap_or_else(|_| panic!("unfinished {kind:?} reverse={reversed} capacity={deny}"));
    }
}

#[tokio::test]
async fn original_and_nonconflicting_targets_share_one_association() {
    for kind in [
        Translation::Original,
        Translation::Port,
        Translation::Address,
        Translation::Mixed,
    ] {
        both(kind, false).await;
    }
}

#[tokio::test]
async fn identical_wire_destinations_have_isolated_replies() {
    for kind in [Translation::Alias, Translation::Colliding] {
        both(kind, false).await;
    }
}

#[tokio::test]
async fn refusing_a_collision_keeps_the_first_worker_and_releases_capacity() {
    both(Translation::Alias, true).await;
}

#[tokio::test]
async fn a_later_target_cannot_borrow_the_first_outbound() {
    for reverse in [false, true] {
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut peers = [Receiver::new().await, Receiver::new().await];
            let (raw, expected) = Translation::Alias.endpoints();
            let mut cfg = configured(&peers[0], Translation::Alias, 2);
            let mut other = cfg["outbound"][0].clone();
            other["tag"] = "other".into();
            other["server"]["port"] = peers[1]
                .listener
                .local_addr()
                .expect("second address")
                .port()
                .into();
            cfg["outbound"]
                .as_array_mut()
                .expect("outbounds")
                .push(other);
            cfg["route"]["rules"][1]["action"]["outbound"] = "other".into();
            let prepared = prepare(&cfg);
            let source = SocketAddr::from(([10, 11, 12, 2], 41027));
            let order = if reverse { [1usize, 0] } else { [0, 1] };
            let mut app = start(&prepared, source, raw[order[0]]);
            let mut pending = Vec::new();
            for i in order {
                let byte = u8::try_from(i).expect("ordinal");
                app.submit(raw[i], vec![byte]).await;
                let [left, right] = &mut peers;
                let (actual, (frame, from)) = tokio::select! {
                    packet=left.packet()=>(0,packet),
                    packet=right.packet()=>(1,packet),
                };
                assert_eq!(actual, i);
                assert_eq!(ip_header(&frame), expected[i]);
                assert_eq!(frame[10], byte);
                pending.push((i, frame, from));
            }
            for (i, frame, from) in pending.into_iter().rev() {
                assert_eq!(
                    peers[i].replies.send_to(&frame, from).await.expect("reply"),
                    frame.len()
                );
                assert_eq!(app.reply().await, (raw[i], source, vec![frame[10]]));
            }
            assert_eq!(app.refusals(), 0);
            app.finish().await;
            assert_eq!(prepared.bundle.resource_budgets.udp_sessions.occupied(), 0);
        })
        .await
        .expect("both selected outbounds");
    }
}
