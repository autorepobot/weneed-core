// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A protected old generation must finish admitted work without admitting
//! replacement sessions from the still-running memory packet backend.
use super::{BOUND, Ipv4Addr, SocketAddr, TcpListener, reply, start, timeout, upload};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

async fn new_tcp() {
    let mut host = Box::pin(start(16)).await;
    let waiting = upload(host.address, 9).await;
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("local target");
    host.control.stop_accepting_listeners();
    host.control.retire_after_drain(None);
    assert!(!host.control.shared.retirement_due());
    let (owner, mut stream, closed) = spawn_client(
        host.peer.take().expect("packet peer"),
        TunTcpConfig::default(),
        SocketAddr::from(([198, 18, 5, 8], 23711)),
        target.local_addr().expect("test address"),
    )
    .expect("start packet client");
    // Keep the upload open until the accept decision. A closed packet
    // bridge may signal either reset or EOF to the simulated client.
    let decision_deadline = tokio::time::Instant::now() + BOUND / 2;
    let mut byte = [0; 1];
    let admitted = tokio::select! {
        result = target.accept() => {
            let (mut receiver, _) = result.expect("test target");
            stream.write_all(b"new").await.expect("fresh request");
            stream.shutdown().await.expect("fresh request closed");
            let mut body = Vec::new();
            receiver.read_to_end(&mut body).await.expect("fresh EOF");
            assert_eq!(body, b"new");
            receiver.shutdown().await.expect("close unexpected admission");
            true
        }
        () = closed.aborted() => false,
        result = stream.read(&mut byte) => {
            assert_eq!(result.expect("read rejected flow"), 0);
            false
        }
        () = tokio::time::sleep_until(decision_deadline) => {
            panic!(
                "admission pending: client={:?}, server={:?}",
                owner.snapshot(),
                host.control.tun_session_snapshot()
            );
        }
    };
    let origin = reply(waiting).await;
    super::wait_counts(&host.control, (1, 0), (usize::from(admitted), 0)).await;
    let stopped = Box::pin(host.finish_inspecting(|packets| {
        let stack = packets.stack.as_ref().expect("memory stack joined");
        assert_eq!(stack.snapshot.accepted_flows, 1, "{stack:?}");
        let sessions = packets.snapshot;
        assert_eq!(sessions.active, 0);
        assert_eq!(sessions.tasks_started, usize::from(admitted));
        assert_eq!(sessions.reports_completed, usize::from(admitted));
        println!(
            "PACKET_STREAM accepted={} tasks={} reports={}",
            stack.snapshot.accepted_flows, sessions.tasks_started, sessions.reports_completed
        );
    }))
    .await;
    owner.stop().await.expect("stop memory client");
    let reports = stopped.drain_native_raw_socks_sessions();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].peer_addr, origin);
    let device = stopped.tun_session_snapshot().expect("final counters");
    println!(
        "DEVICE_FENCE transport=tcp admitted={admitted} completed={} prior_reply=1",
        device.tcp_reports_completed
    );
    assert!(!admitted);
    assert_eq!(device.tcp_reports_completed, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_packet_stream_cannot_refill_a_retiring_mixed_owner() {
    timeout(BOUND, Box::pin(new_tcp()))
        .await
        .expect("memory device, pending upload and owner joins");
}

async fn submit(link: &mut MemoryPacketIo, source: SocketAddr, destination: SocketAddr, byte: u8) {
    let packet = encode_udp_packet(
        &UdpDatagram {
            source,
            destination,
            payload: vec![byte],
        },
        1500,
    )
    .expect("UDP envelope");
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    loop {
        match link.try_send(&packet) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                tick.tick().await;
            }
            Err(err) => panic!("memory submission failed: {err}"),
        }
    }
}

async fn retained_datagram(
    link: &mut MemoryPacketIo,
    target: &tokio::net::UdpSocket,
    source: SocketAddr,
    byte: u8,
) {
    let destination = target.local_addr().expect("local address");
    submit(link, source, destination, byte).await;
    let mut seen = [0_u8; 16];
    let (n, origin) = target.recv_from(&mut seen).await.expect("existing target");
    assert_eq!(&seen[..n], &[byte]);
    assert_eq!(target.send_to(&seen[..n], origin).await.expect("reply"), n);
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    loop {
        if let Some(pkt) = link.try_recv().expect("old packet reply") {
            let response = decode_udp_packet(&pkt, 1500).expect("reply envelope");
            assert_eq!(
                (response.source, response.destination, response.payload),
                (destination, source, vec![byte])
            );
            return;
        }
        tick.tick().await;
    }
}

async fn old_udp() {
    let mut host = Box::pin(start(0)).await;
    let established = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("original UDP target");
    let extra = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("fresh UDP target");
    let link = host.peer.as_mut().expect("UDP peer");
    let source = SocketAddr::from(([198, 18, 5, 7], 21111));
    retained_datagram(link, &established, source, 1).await;
    host.control.stop_accepting_listeners();
    host.control.retire_after_drain(None);
    assert!(!host.control.shared.retirement_due());
    // The new source and the subsequent confirmed reply share the same
    // input queue. No silence or short timeout is used as proof of refusal.
    submit(
        link,
        SocketAddr::from(([198, 18, 5, 8], 21112)),
        extra.local_addr().expect("target"),
        2,
    )
    .await;
    retained_datagram(link, &established, source, 3).await;
    let active = host
        .control
        .tun_session_snapshot()
        .expect("UDP owners")
        .udp_active;
    let stopped = Box::pin(host.finish()).await;
    let device = stopped.tun_session_snapshot().expect("stopped owners");
    println!(
        "DEVICE_FENCE transport=udp active={active} completed={} prior_replies=2",
        device.udp_reports_completed
    );
    assert_eq!((active, device.udp_reports_completed), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_association_can_reply_but_a_new_source_cannot_register() {
    timeout(BOUND, Box::pin(old_udp()))
        .await
        .expect("confirmed UDP barrier");
}
