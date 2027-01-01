// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe removal of the actual delivery sender without polling the command queue.
use super::{NativeTunStack, WgStackConfig, WgVirtualStack};
use std::net::IpAddr;
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use weneed_netstack_proto::wire::{IpAddress, IpHeader, transport::write_udp_ip_packet};

fn reply(port: u16, sequence: u16) -> Vec<u8> {
    let header = IpHeader {
        source: IpAddress::V4([10, 75, 0, 2]),
        destination: IpAddress::V4([10, 75, 0, 1]),
        protocol: 17,
        hop_limit: 64,
        traffic_class: 0,
        identification: u32::from(sequence),
        dont_fragment: false,
        flow_label: 0,
    };
    write_udp_ip_packet(&header, 4001, port, &sequence.to_be_bytes())
        .expect("local UDP reply")
        .to_vec()
}

async fn idle_return(kind: NativeTunStack) {
    let (egress, mut output) = mpsc::channel(4);
    let (stack, _incoming) = WgVirtualStack::spawn(
        WgStackConfig {
            stack: kind,
            addresses: vec![(IpAddr::from([10, 75, 0, 1]), 24)],
            ..WgStackConfig::default()
        },
        egress,
    )
    .expect("virtual UDP endpoint");
    let handle = stack.handle.clone();
    let mut witnesses = Vec::new();
    let mut writers = Vec::new();
    for sequence in 0..32 {
        let socket = handle.open_udp().await.expect("live association");
        let port = socket.port();
        let (reader, writer) = socket.into_split();
        let mut receiver = reader.release_and_observe();
        let last = writer.clone();
        drop(writer);
        assert!(handle.try_push_inbound_packet(11, reply(port, sequence)));
        let late = receiver.recv().await.expect("writer still owns this port");
        assert_eq!(late.dst.port(), port);
        assert_eq!(late.payload, sequence.to_be_bytes());
        witnesses.push(receiver);
        writers.push(last);
    }

    // All permits are held but no command is ready to wake the actor.
    let permits = handle
        .cmd_tx
        .try_reserve_many(handle.cmd_tx.max_capacity())
        .expect("reserve ordinary command slots");
    assert_eq!(handle.cmd_tx.capacity(), 0);
    let mut queued = Box::pin(handle.open_udp());
    assert!(
        queued
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(queued);
    let mut sending = Box::pin(writers[0].send_to(vec![7], ([10, 75, 0, 2], 4001).into()));
    assert!(
        sending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(sending);
    let before = Instant::now();
    drop(writers);
    for mut receiver in witnesses {
        assert!(receiver.recv().await.is_none(), "{kind:?} stale delivery");
    }
    // Time is paused. A timer-driven cleanup would have advanced this clock.
    assert_eq!(Instant::now(), before, "{kind:?} waited for a timer");
    assert_eq!(handle.cmd_tx.capacity(), 0);
    drop(permits);
    let next = handle.open_udp().await.expect("resumed admission");
    assert_eq!(next.port(), 49152 + 32, "canceled waiter consumed a port");
    drop(next);
    stack.stop().await;
    assert!(
        output.recv().await.is_none(),
        "cancelled enqueue reached the device"
    );
    assert_eq!(handle.memory_usage_snapshot().0, 0);
}

#[tokio::test(start_paused = true)]
async fn idle_returns_require_neither_queue_capacity_nor_a_maintenance_tick() {
    for kind in [NativeTunStack::Weneed, NativeTunStack::Smoltcp] {
        timeout(Duration::from_secs(90), idle_return(kind))
            .await
            .expect("bounded coalesced release");
    }
}
