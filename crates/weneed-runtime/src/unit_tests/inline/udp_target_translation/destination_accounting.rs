// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold the client tuples and the destination budget constant while changing
//! who resolves the outbound address. All physical endpoints are loopback.
use super::*;
use serde_json::json;

const ADDRESS: &str = "addressDependent";
const STRICT: &str = "addressAndPortDependent";

async fn verify(mapping: &str, direct: bool, reverse: bool) {
    let mut receiver = Receiver::new().await;
    let port = receiver.replies.local_addr().expect("receiver").port();
    let (raw, _) = Translation::Colliding.endpoints();
    let mut endpoint = wireguard::configured(&receiver, Translation::Colliding, 2);
    endpoint["general"]["limits"] = json!({"maxUdpSessions":2,"maxUdpDestinationsPerSession":1});
    endpoint["endpoints"][0]["settings"]["udpNat"]["mapping"] = mapping.into();
    let registered = prepare(&endpoint);
    let capacity = &registered.bundle.resource_budgets.udp_sessions;

    let mut routes = configuration(&receiver, Translation::Colliding, 2);
    let names = if direct {
        ["a.test", "b.test"]
    } else {
        ["a.test", "a.test"]
    };
    for (index, name) in names.iter().enumerate() {
        let action = &mut routes["route"]["rules"][index]["action"];
        action["overrideAddress"] = (*name).into();
        action["overridePort"] = port.into();
    }
    if direct {
        routes["outbound"] = json!([{"tag":"echo","protocol":"direct"}]);
    }
    routes["dns"] = json!({
        "ipStrategy":"ipv4Only",
        "resolvers":[{"tag":"only","type":"hosts","settings":{"entries":{
            "a.test":["127.0.0.1"],"b.test":["127.0.0.1"]
        }}}],
        "final":"only"
    });
    let service = prepare(&routes);
    let dispatcher = service.bundle.udp.clone().expect("routing");
    let (device, _application) = MemoryPacketIo::pair(1500, 16).expect("memory device");
    let running = service
        .start(device, TunTcpConfig::default())
        .await
        .expect("DNS ready");
    let source = SocketAddr::from(([10, 11, 12, 2], 41555));
    let order = if reverse { [1, 0] } else { [0, 1] };
    let mut app = wireguard::start_with(&registered, source, raw[order[0]], dispatcher);
    let mut pending = Vec::new();
    for index in order {
        let byte = u8::try_from(index + 1).expect("ordinal");
        app.submit(raw[index], vec![byte]).await;
        let next = async {
            if direct {
                let mut bytes = [0; 8];
                let (n, peer) = receiver
                    .replies
                    .recv_from(&mut bytes)
                    .await
                    .expect("loopback delivery");
                assert_eq!(&bytes[..n], &[byte]);
                (vec![byte], peer)
            } else {
                let (frame, peer) = receiver.wire_packet().await;
                assert_eq!(frame, domains::domain_frame(names[index], port, byte));
                (frame, peer)
            }
        };
        let result = tokio::select! {
            packet = next => Some(packet),
            () = async { while app.refusals() == 0 { tokio::task::yield_now().await; } } => None,
        };
        if let Some((packet, peer)) = result {
            pending.push((raw[index], byte, packet, peer));
        } else {
            break;
        }
    }
    let delivered = pending.len();
    if let [left, right] = pending.as_slice() {
        assert_ne!(
            left.3, right.3,
            "colliding return addresses must be isolated"
        );
    }
    for (original, byte, packet, origin) in pending.into_iter().rev() {
        assert_eq!(
            receiver
                .replies
                .send_to(&packet, origin)
                .await
                .expect("reply"),
            packet.len()
        );
        assert_eq!(app.reply().await, (original, source, vec![byte]));
    }
    let live = capacity.occupied();
    let refused = app.refusals();
    app.finish().await;
    assert_eq!(capacity.occupied(), 0);
    assert!(running.stop().await.expect("stop DNS").cleanup_clean);
    println!(
        "destination mapping={mapping} direct={direct} reverse={reverse} delivered={delivered} occupied={live} refused={refused}"
    );
    assert_eq!((delivered, live, refused), (2, 2, 0));
}

async fn both(mapping: &str, direct: bool) {
    for reverse in [false, true] {
        tokio::time::timeout(
            Duration::from_secs(60),
            Box::pin(verify(mapping, direct, reverse)),
        )
        .await
        .unwrap_or_else(|_| {
            panic!("unfinished mapping={mapping} direct={direct} reverse={reverse}")
        });
    }
}

#[tokio::test]
async fn addressed_local_dns_counts_the_resolved_address() {
    both(ADDRESS, true).await;
}

#[tokio::test]
async fn dedicated_local_dns_counts_the_resolved_address() {
    both(STRICT, true).await;
}

#[tokio::test]
async fn addressed_remote_dns_counts_the_forwarded_name() {
    both(ADDRESS, false).await;
}

#[tokio::test]
async fn dedicated_remote_dns_counts_the_forwarded_name() {
    both(STRICT, false).await;
}

async fn intercepted(mapping: &str) {
    let mut receiver = Receiver::new().await;
    let mut endpoint = wireguard::configured(&receiver, Translation::Original, 2);
    endpoint["general"]["limits"] = json!({"maxUdpSessions":2,"maxUdpDestinationsPerSession":1});
    endpoint["endpoints"][0]["settings"]["udpNat"]["mapping"] = mapping.into();
    let registered = prepare(&endpoint);
    let mut routes = configuration(&receiver, Translation::Original, 2);
    routes["route"] = json!({
        "rules":[{"when":{"dstPort":[53]},"action":{"type":"hijackDns"}}],
        "final":"echo"
    });
    routes["dns"] = json!({
        "ipStrategy":"ipv4Only",
        "resolvers":[{"tag":"only","type":"hosts","settings":{"entries":{"a.test":["127.0.0.17"]}}}],
        "final":"only"
    });
    let service = prepare(&routes);
    let dispatcher = service.bundle.udp.clone().expect("dispatcher");
    let (device, _application) = MemoryPacketIo::pair(1500, 16).expect("memory device");
    let running = service
        .start(device, TunTcpConfig::default())
        .await
        .expect("DNS ready");
    let source = SocketAddr::from(([10, 11, 12, 2], 41551));
    let target = SocketAddr::from(([192, 0, 2, 17], 53));
    let other = SocketAddr::from(([192, 0, 2, 18], 5551));
    let mut app = wireguard::start_with(&registered, source, target, dispatcher);
    for id in [17u16, 18] {
        let mut query = id.to_be_bytes().to_vec();
        query.extend_from_slice(b"\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01");
        app.submit(target, query).await;
        let (from, to, answer) = app.reply().await;
        assert_eq!((from, to), (target, source));
        assert!(answer.len() >= 16);
        assert_eq!(&answer[..2], &id.to_be_bytes());
        assert_ne!(answer[2] & 0x80, 0);
        assert_eq!(answer[3] & 0xf, 0);
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1);
        assert!(answer.windows(4).any(|v| v == [127, 0, 0, 17]));
        if id == 17 {
            app.submit(other, vec![99]).await;
            tokio::select! {
                packet = receiver.wire_packet() => panic!("unexpected second destination: {packet:?}"),
                () = async { while app.refusals()==0 { tokio::task::yield_now().await; }} => {}
            }
        }
    }
    assert_eq!(app.refusals(), 1);
    app.finish().await;
    assert_eq!(
        registered.bundle.resource_budgets.udp_sessions.occupied(),
        0
    );
    assert!(running.stop().await.expect("DNS stop").cleanup_clean);
}

#[tokio::test]
async fn intercepted_dns_and_forwarding_share_the_peer_destination_limit() {
    for mapping in ["endpointIndependent", STRICT] {
        tokio::time::timeout(Duration::from_secs(45), Box::pin(intercepted(mapping)))
            .await
            .unwrap_or_else(|_| panic!("intercepted DNS did not return via {mapping}"));
    }
}
