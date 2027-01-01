// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold every tunnel output slot across the last writer and an allocation fence.
use super::{NativeTunStack, WgStackConfig, WgVirtualStack};
use std::time::Duration;
use tokio::sync::mpsc;
use weneed_netstack_proto::wire::{IpPacket, transport::UdpDatagram};

async fn observe(kind: NativeTunStack) -> bool {
    let (output, mut packets) = mpsc::channel(1);
    let blocked = output
        .clone()
        .try_reserve_owned()
        .expect("exclusive egress");
    let (stack, _accepted) = WgVirtualStack::spawn(
        WgStackConfig {
            stack: kind,
            addresses: vec![([10, 71, 0, 1].into(), 24)],
            ..WgStackConfig::default()
        },
        output,
    )
    .expect("local stack");
    let handle = stack.handle.clone();
    let socket = handle.open_udp().await.expect("outbound binding");
    let port = socket.port();
    let (reader, writer) = socket.into_split();
    let mut witness = reader.release_and_observe();
    let target = ([10, 71, 0, 2], 1234).into();
    writer
        .send_to(vec![0x45], target)
        .await
        .expect("admitted send");
    drop(writer);

    // This reply proves that the supervisor has handled the preceding UDP command.
    let next = handle.open_udp().await.expect("command fence");
    let returned = witness.is_closed();
    assert!(packets.is_empty(), "output slot is still reserved");
    drop(blocked);

    // The fallback tries delivery synchronously and discards on a full tunnel.
    // The native engine holds its valid send until the device has capacity.
    let (expected, marker) = if kind == NativeTunStack::Smoltcp {
        next.send_to(vec![0x71], target)
            .await
            .expect("delivery sentinel");
        (next.port(), 0x71)
    } else {
        (port, 0x45)
    };
    let packet = packets.recv().await.expect("positive delivery receipt");
    let ip = IpPacket::parse(&packet).expect("delivered IP packet");
    let udp = UdpDatagram::parse(ip.header.source, ip.header.destination, ip.payload, true)
        .expect("valid delivered datagram");
    assert_eq!(udp.source_port, expected);
    assert_eq!(udp.destination_port, target.port());
    assert_eq!(udp.payload, [marker]);
    assert!(
        witness.recv().await.is_none(),
        "binding did not retire after dispatch"
    );
    drop(next);
    stack.stop().await;
    assert_eq!(handle.memory_usage_snapshot().0, 0);
    eprintln!(
        "{kind:?} held_port={port} retired_while_blocked={returned} delivered_source={expected}"
    );
    returned
}

#[tokio::test]
async fn blocked_egress_keeps_only_the_still_queued_native_datagram_alive() {
    for kind in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        let released = tokio::time::timeout(Duration::from_secs(60), observe(kind))
            .await
            .expect("drain the blocked tunnel");
        assert_eq!(
            released,
            kind == NativeTunStack::Smoltcp,
            "{kind:?} lifetime"
        );
    }
}

#[tokio::test]
async fn stopping_with_a_blocked_output_releases_owners_and_memory() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (output, mut packets) = mpsc::channel(1);
        let blocked = output.clone().try_reserve_owned().expect("held output");
        let (stack, _accepted) = WgVirtualStack::spawn(
            WgStackConfig {
                stack: NativeTunStack::Weneed,
                addresses: vec![([10, 79, 0, 1].into(), 24)],
                ..WgStackConfig::default()
            },
            output,
        )
        .expect("native endpoint");
        let handle = stack.handle.clone();
        let socket = handle.open_udp().await.expect("port");
        let (reader, writer) = socket.into_split();
        let mut witness = reader.release_and_observe();
        for n in 0..12 {
            writer
                .send_to(vec![n], ([10, 79, 0, 2], 42).into())
                .await
                .expect("admitted");
        }
        drop(writer);
        let fence = handle.open_udp().await.expect("commands dispatched");
        assert!(!witness.is_closed());
        stack.stop().await;
        assert!(witness.recv().await.is_none());
        assert_eq!(handle.memory_usage_snapshot().0, 0);
        drop((blocked, fence));
        assert!(packets.recv().await.is_none());
    })
    .await
    .expect("bounded shutdown under device backpressure");
}
