// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Packet and proxy owners share dispatch resources, never terminal reports.

use super::{BOUND, Ipv4Addr, SocketAddr, TcpListener, reply, start, timeout, upload, wait_counts};
use std::net::SocketAddrV4;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{PacketIo, TunTcpConfig, UdpDatagram};

async fn two_flows(packet_first: bool) {
    let mut host = Box::pin(start(16)).await;
    let proxy = upload(host.address, 3).await;
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("packet recipient");
    let SocketAddr::V4(address) = target.local_addr().expect("local endpoint") else {
        panic!("IPv4 loopback expected");
    };
    let (owner, mut stream, _abort) = spawn_client(
        host.peer.take().expect("memory link"),
        TunTcpConfig::default(),
        SocketAddrV4::new(Ipv4Addr::new(198, 18, 1, 9), 22301),
        address,
    )
    .expect("TCP packet peer");
    stream.write_all(b"packet").await.expect("request");
    stream.shutdown().await.expect("packet half-close");
    let (mut responder, _) = target.accept().await.expect("direct TCP target");
    let mut bytes = Vec::new();
    responder.read_to_end(&mut bytes).await.expect("target EOF");
    assert_eq!(bytes, b"packet");
    wait_counts(&host.control, (0, 1), (0, 1)).await;
    let busy = host
        .control
        .native_raw_socks_snapshot()
        .expect("listener still active");
    assert_eq!(busy.registry_entries, 2, "{busy:?}");
    assert!(!host.control.cancel_native_raw_session(1));
    assert!(!host.control.cancel_native_raw_session(2));
    assert!(host.control.take_native_raw_socks_session().is_none());
    host.control.stop_accepting_listeners();
    host.control.retire_after_drain(None);
    let initially_due = host.control.shared.retirement_due();
    let respond = async {
        responder
            .write_all(b"reply")
            .await
            .expect("return after FIN");
        responder.shutdown().await.expect("reverse FIN");
        bytes.clear();
        stream.read_to_end(&mut bytes).await.expect("reverse reply");
        assert_eq!(bytes, b"reply");
    };
    let (origin, due_after_first) = if packet_first {
        respond.await;
        wait_counts(&host.control, (0, 1), (1, 0)).await;
        assert!(host.control.take_native_raw_socks_session().is_none());
        let due = host.control.shared.retirement_due();
        (reply(proxy).await, due)
    } else {
        let origin = reply(proxy).await;
        wait_counts(&host.control, (1, 0), (0, 1)).await;
        let due = host.control.shared.retirement_due();
        respond.await;
        (origin, due)
    };
    wait_counts(&host.control, (1, 0), (1, 0)).await;
    let stopped = Box::pin(host.finish()).await;
    let records = stopped.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].peer_addr, origin);
    assert_eq!(records[0].ingress, crate::CoreSessionIngress::NativeStream);
    assert_eq!(
        stopped
            .tun_session_snapshot()
            .expect("device")
            .tcp_reports_completed,
        1
    );
    owner.stop().await.expect("join memory peer");
    assert!(!initially_due, "both sources were still active");
    assert!(
        !due_after_first,
        "the remaining owner still had a pending response"
    );
    println!("mixed packet_first={packet_first} registry=2 proxy=1 tcp=1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_half_close_releases_only_its_own_business() {
    for first in [false, true] {
        timeout(BOUND, Box::pin(two_flows(first)))
            .await
            .expect("mixed flow deadline");
    }
}

async fn datagrams() {
    let mut host = Box::pin(start(1)).await;
    let target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("UDP target");
    let source = SocketAddr::from(([198, 18, 5, 7], 21111));
    let destination = target.local_addr().expect("loopback");
    let link = host.peer.as_mut().expect("in-memory UDP peer");
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    for payload in [b"hello".as_slice(), b"", b"again"] {
        let request = UdpDatagram {
            source,
            destination,
            payload: payload.to_vec(),
        };
        let packet = encode_udp_packet(&request, 1500).expect("valid packet");
        loop {
            match link.try_send(&packet) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tick.tick().await;
                }
                Err(e) => panic!("memory ingress: {e}"),
            }
        }
        let mut response = [0u8; 32];
        let (n, peer) = target
            .recv_from(&mut response)
            .await
            .expect("receive datagram");
        assert_eq!(&response[..n], payload);
        assert_eq!(
            target
                .send_to(payload, peer)
                .await
                .expect("return datagram"),
            n
        );
        let reply = loop {
            if let Some(bytes) = link.try_recv().expect("memory reply") {
                break decode_udp_packet(&bytes, 1500).expect("UDP reply");
            }
            tick.tick().await;
        };
        assert_eq!((reply.source, reply.destination), (destination, source));
        assert_eq!(reply.payload, payload);
        let device = host.control.tun_session_snapshot().expect("UDP state");
        assert_eq!((device.udp_active, device.udp_reports_completed), (1, 0));
    }
    host.control.stop_accepting_listeners();
    host.control.retire_after_drain(None);
    let due_while_active = host.control.shared.retirement_due();
    host.control.retire_after_drain(Some(Duration::ZERO));
    let due_at_deadline = host.control.shared.retirement_due();
    drop(target);
    let stopped = Box::pin(host.finish()).await;
    let device = stopped.tun_session_snapshot().expect("final UDP state");
    assert_eq!(
        (device.tcp_reports_completed, device.udp_reports_completed),
        (0, 1)
    );
    assert_eq!(
        stopped
            .native_raw_socks_snapshot()
            .expect("proxy")
            .reports_completed,
        0
    );
    assert!(stopped.take_native_raw_socks_session().is_none());
    assert!(
        !due_while_active,
        "a device association still owns its route"
    );
    assert!(
        due_at_deadline,
        "an explicit interruption must remain immediate"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_counts_one_udp_association_only_when_it_ends() {
    timeout(BOUND, Box::pin(datagrams()))
        .await
        .expect("UDP receipt deadline");
}
