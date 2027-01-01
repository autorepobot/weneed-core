// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise all virtual UDP ports in both backends, including device backpressure.
use super::{
    NativeTunStack, StackCmd, WgStackConfig, WgUdpSocket, WgVirtualStack, WgVirtualStackHandle,
};
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc;

const FIRST: u16 = 49152;
const COUNT: usize = 16384;

async fn require_full(handle: &WgVirtualStackHandle) {
    match handle.open_udp().await {
        Err(err) => assert_eq!(err.kind(), io::ErrorKind::AddrInUse),
        Ok(port) => panic!("unexpected UDP port {}", port.port()),
    }
}

async fn occupy_all(handle: &WgVirtualStackHandle) -> Vec<WgUdpSocket> {
    let mut sockets = Vec::with_capacity(COUNT);
    let mut bound = BTreeSet::new();
    for _ in 0..COUNT {
        let socket = handle.open_udp().await.expect("available unique port");
        assert!(bound.insert(socket.port()));
        sockets.push(socket);
    }
    assert!(bound.iter().copied().eq(FIRST..=u16::MAX));
    require_full(handle).await;
    sockets
}

async fn observe(kind: NativeTunStack) {
    let (egress, _packets) = mpsc::channel(4);
    let (stack, _accepted) = WgVirtualStack::spawn(
        WgStackConfig {
            stack: kind,
            addresses: vec![(IpAddr::from([10, 57, 0, 1]), 24)],
            ..WgStackConfig::default()
        },
        egress,
    )
    .expect("isolated stack");
    let handle = stack.handle.clone();
    let mut sockets = occupy_all(&handle).await;
    let highest = sockets.pop().expect("maximum port");
    assert_eq!(highest.port(), u16::MAX);
    let (reader, writer) = highest.into_split();
    drop(writer);
    require_full(&handle).await;
    drop(reader);
    let single = handle.open_udp().await.expect("exactly one free port");
    assert_eq!(single.port(), u16::MAX);
    sockets.push(single);
    require_full(&handle).await;

    // The current-thread stack cannot run between the mailbox barrier and
    // the last release. Every return slot will be needed simultaneously.
    let commands = handle.cmd_tx.max_capacity();
    assert_eq!(commands, 512);
    for _ in 0..commands {
        assert!(
            handle
                .cmd_tx
                .try_send(StackCmd::RevokePeer { peer_id: 41 })
                .is_ok()
        );
    }
    drop(sockets);
    assert_eq!(handle.cmd_tx.capacity(), 0);

    let mut recovered = occupy_all(&handle).await;
    stack.stop().await;
    assert_eq!(handle.memory_usage_snapshot().0, 0);
    for socket in &mut recovered {
        assert!(socket.recv_from().await.is_none());
    }
    let error = recovered[0]
        .send_to(vec![42], ([10, 57, 0, 2], 42).into())
        .await
        .expect_err("closed command queue");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    drop(recovered);
    eprintln!(
        "{kind:?} ports={COUNT} single={} queued={commands} reused={COUNT} closed={COUNT}",
        u16::MAX
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reclaim_all_virtual_ports_with_the_command_queue_full() {
    for kind in [NativeTunStack::Weneed, NativeTunStack::Smoltcp] {
        tokio::time::timeout(Duration::from_secs(120), observe(kind))
            .await
            .expect("bounded virtual allocation and teardown");
    }
}

// Repeatedly reuse the only available binding, including the upper address boundary.
async fn exercise_rebinding(kind: NativeTunStack) {
    use weneed_netstack_proto::wire::{IpAddress, IpHeader, transport::write_udp_ip_packet};
    let (egress, _packets) = mpsc::channel(8);
    let (stack, _incoming) = WgVirtualStack::spawn(
        WgStackConfig {
            stack: kind,
            addresses: vec![([10, 57, 0, 1].into(), 24)],
            ..WgStackConfig::default()
        },
        egress,
    )
    .expect("bind virtual stack");
    let handle = stack.handle.clone();
    let mut bound = occupy_all(&handle).await;
    let mut current = bound.pop().expect("top port");
    let header = IpHeader {
        source: IpAddress::V4([10, 57, 0, 2]),
        destination: IpAddress::V4([10, 57, 0, 1]),
        protocol: 17,
        hop_limit: 64,
        traffic_class: 0,
        identification: 29,
        dont_fragment: false,
        flow_label: 0,
    };
    for sequence in 1..=12_u16 {
        assert_eq!(current.port(), u16::MAX);
        let (mut reader, writer) = current.into_split();
        let sender = writer.clone();
        drop(writer);
        let send = |token: u16| {
            let frame = write_udp_ip_packet(&header, 4001, u16::MAX, &token.to_be_bytes())
                .expect("reply packet");
            assert!(handle.try_push_inbound_packet(44, frame.to_vec()));
        };
        send(sequence);
        drop(sender);
        require_full(&handle).await;
        let reply = reader
            .recv_from()
            .await
            .expect("waiting reader still owns the port");
        assert_eq!(reply.payload, sequence.to_be_bytes());
        drop(reader);
        current = handle
            .open_udp()
            .await
            .expect("same port reusable exactly once");
        require_full(&handle).await;
        // UDP has no generation tag on the wire. A deliberately delayed, byte-identical
        // packet sent only after rebinding can reach the new socket on every variant.
        send(sequence);
        let late = current
            .recv_from()
            .await
            .expect("post-rebind duplicate classified");
        assert_eq!(late.payload, sequence.to_be_bytes());
        assert_eq!(late.dst.port(), u16::MAX);
        send(sequence + 50);
        let fresh = current.recv_from().await.expect("current reply");
        assert_eq!(fresh.payload, (sequence + 50).to_be_bytes());
    }
    drop((current, bound));
    stack.stop().await;
    assert_eq!(handle.memory_usage_snapshot().0, 0);
    eprintln!("{kind:?} singleton_reuses=12 tagged_old_wire_duplicates_received_after_rebind=12");
}

#[tokio::test(flavor = "current_thread")]
async fn observe_delayed_replies_and_reuse_at_the_port_boundary() {
    for kind in [NativeTunStack::Weneed, NativeTunStack::Smoltcp] {
        tokio::time::timeout(Duration::from_secs(180), exercise_rebinding(kind))
            .await
            .expect("bounded repeated UDP retirement");
    }
}

async fn observe_blocked_native_rebind() {
    use weneed_netstack_proto::wire::{IpPacket, transport::UdpDatagram};
    let (egress, mut frames) = mpsc::channel(1);
    let held = egress.clone().try_reserve_owned().expect("blocked device");
    let (stack, _incoming) = WgVirtualStack::spawn(
        WgStackConfig {
            stack: NativeTunStack::Weneed,
            addresses: vec![([10, 82, 0, 1].into(), 24)],
            ..WgStackConfig::default()
        },
        egress,
    )
    .expect("native stack");
    let handle = stack.handle.clone();
    let mut sockets = occupy_all(&handle).await;
    let last = sockets.pop().expect("highest port");
    assert_eq!(last.port(), u16::MAX);
    let (reader, writer) = last.into_split();
    let mut witness = reader.release_and_observe();
    writer
        .send_to(b"previous binding".to_vec(), ([10, 82, 0, 2], 8888).into())
        .await
        .expect("admitted before device handoff");
    drop(writer);
    let attempt = handle.open_udp().await;
    let early = match &attempt {
        Ok(socket) => {
            assert_eq!(socket.port(), u16::MAX);
            true
        }
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            false
        }
    };
    assert!(frames.is_empty());
    drop(held);
    let packet = frames
        .recv()
        .await
        .expect("original datagram reached the tunnel");
    let frame = IpPacket::parse(&packet).expect("IP frame");
    let datagram = UdpDatagram::parse(
        frame.header.source,
        frame.header.destination,
        frame.payload,
        true,
    )
    .expect("valid UDP packet");
    assert_eq!(datagram.source_port, u16::MAX);
    assert_eq!(datagram.payload, b"previous binding");
    assert!(witness.recv().await.is_none(), "old binding did not retire");
    let replacement = match attempt {
        Ok(socket) => socket,
        Err(_) => handle.open_udp().await.expect("released after handoff"),
    };
    assert_eq!(replacement.port(), u16::MAX);
    require_full(&handle).await;
    drop((replacement, sockets));
    stack.stop().await;
    assert_eq!(handle.memory_usage_snapshot().0, 0);
    eprintln!(
        "bulk_bound={COUNT} early_rebound={early} delivered_prior_source=65535 replacement=65535"
    );
    assert!(
        !early,
        "the pending datagram's source was rebound before handoff"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn queued_native_frames_block_rebinding_until_tunnel_handoff() {
    tokio::time::timeout(Duration::from_secs(180), observe_blocked_native_rebind())
        .await
        .expect("bounded native output receipt and reuse");
}
