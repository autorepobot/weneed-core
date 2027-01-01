// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify the selected wire header independently of the client's logical
//! source, including for a DNS identity attached to a real (non-fake) IP.
use super::domains::{domain_frame, ip_frame};
use super::*;
use weneed_protocols::udp_hooks::UdpFullConeOpenRequest;
use weneed_routing_core::{
    Destination, Host, InboundIdentity, InboundPrincipal, InboundProtocol, Network,
};

const NAME: &str = "intended.example";
const NEW_PORT: u16 = 28730;

async fn check_name(disable: bool, explicit: Option<&str>, expected: Vec<u8>) {
    let mut peer = Receiver::new().await;
    let mut cfg = configuration(&peer, Translation::Original, 1);
    let mut action = serde_json::json!({"type":"route","outbound":"echo",
        "udpDisableDomainUnmapping":disable,"overridePort":NEW_PORT});
    if let Some(host) = explicit {
        action["overrideAddress"] = host.into();
    }
    cfg["route"] = serde_json::json!({
        "rules":[{"when":{"domain":[NAME]},"action":action}],"final":"echo"
    });
    let prepared = prepare(&cfg);
    let dispatcher = prepared.bundle.udp.clone().expect("UDP selection");
    let stop = CancellationToken::new();
    let original = SocketAddr::from(([192, 0, 2, 48], 6124));
    let request = UdpFullConeOpenRequest {
        logical: Destination::new(
            Network::Udp,
            Host::Domain(DomainName::new(NAME).expect("domain")),
            original.port(),
        ),
        raw_target: Some(original),
        mapping: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
        deadline: Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline"),
        scope: None,
        source: Some(SocketAddr::from(([172, 19, 0, 2], 43604))),
        inbound: Some(Arc::new(InboundIdentity::new(
            "inside",
            InboundProtocol::Tun,
        ))),
        principal: InboundPrincipal::default(),
        dns: None,
        initial_payload: Some(&[77]),
        dscp: None,
    };
    let plan = Arc::new(
        dispatcher
            .prepare_udp_route(&request, &stop)
            .await
            .expect("route")
            .expect("prepared"),
    );
    let mut open = dispatcher
        .open_routed_udp(
            Arc::clone(&dispatcher),
            request,
            Some(Arc::clone(&plan)),
            &stop,
        )
        .await
        .expect("owner");
    let (status, (frame, peer_addr)) = tokio::join!(
        open.writer.send_routed(&[77], original, Some(&plan)),
        peer.wire_packet()
    );
    status.expect("sent");
    assert_eq!(frame, expected);
    assert_eq!(
        peer.replies
            .send_to(&frame, peer_addr)
            .await
            .expect("reply"),
        frame.len()
    );
    let packet = open.reader.recv_from().await.expect("restored");
    assert_eq!((packet.source, packet.payload), (original, vec![77]));
    open.writer.close().await.expect("retire");
    stop.cancel();
}

#[tokio::test]
async fn preserving_a_real_ip_does_not_erase_an_explicit_port_or_address() {
    tokio::time::timeout(Duration::from_secs(60), async {
        check_name(false, None, domain_frame(NAME, NEW_PORT, 77)).await;
        check_name(true, None, ip_frame([192, 0, 2, 48], NEW_PORT, 77)).await;
        check_name(
            true,
            Some("198.51.100.57"),
            ip_frame([198, 51, 100, 57], NEW_PORT, 77),
        )
        .await;
        check_name(
            false,
            Some("new.example"),
            domain_frame("new.example", NEW_PORT, 77),
        )
        .await;
    })
    .await
    .expect("bounded DNS restoration");
}

#[tokio::test]
async fn an_unmapped_peer_does_not_inherit_a_translated_logical_source() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut peer = Receiver::new().await;
        let kind = Translation::Colliding;
        let (raw, expected) = kind.endpoints();
        let prepared = prepare(&configuration(&peer, kind, 1));
        let (device, mut app) = MemoryPacketIo::pair(1500, 16).expect("memory");
        let core = prepared
            .start(device, TunTcpConfig::default())
            .await
            .expect("start");
        let source = SocketAddr::from(([172, 19, 0, 2], 48000));
        upload(&mut app, source, raw[0], b"q");
        let (wire, from) = peer.packet().await;
        assert_eq!(ip_header(&wire), expected[0]);
        let other = ip_frame([198, 51, 100, 72], expected[0].port() + 1, b'v');
        for (packet, actual) in [(other.clone(), ip_header(&other)), (wire, raw[0])] {
            assert_eq!(
                peer.replies.send_to(&packet, from).await.expect("reply"),
                packet.len()
            );
            let reply = download(&mut app).await;
            assert_eq!(
                (reply.source, reply.destination, reply.payload),
                (actual, source, vec![packet[10]])
            );
        }
        let report = core.stop().await.expect("stop");
        assert!(report.cleanup_clean, "{report:?}");
    })
    .await
    .expect("unmapped UDP source");
}
