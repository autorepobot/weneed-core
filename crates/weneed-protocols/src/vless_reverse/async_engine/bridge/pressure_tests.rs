// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::io::AsyncWriteExt;

fn frame_for(status: MuxStatus, session_id: u16) -> MuxFrame {
    MuxFrame {
        session_id,
        status,
        opt: 0,
        target: (status == MuxStatus::New).then_some(MuxTarget {
            net: MuxNet::Tcp,
            port: 443,
            addr: crate::vless_reverse::MuxAddr::Ipv4([127, 0, 0, 1]),
        }),
        endpoints: None,
        payload: None,
    }
}

#[tokio::test]
async fn reverse_identity_duplicate_new_cannot_send_another_streams_end() {
    for draining in [false, true] {
        let pool = super::tests::test_bridge_pool(30);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let routes = ReadSubMap::default();
        let (writer, mut frames) = mpsc::channel(4);
        let (sender, _receiver) = mpsc::channel(2);
        let _lease = admission::Lease::register(&pool, worker, &routes, 12, sender, 4)
            .expect("register live route");
        let cancel = CancellationToken::new();
        let drain = Arc::new(AtomicBool::new(draining));
        pool.dispatch_bridge_business_frame(
            worker,
            frame_for(MuxStatus::New, 12),
            &routes,
            &writer,
            None,
            &cancel,
            &drain,
        )
        .await;
        assert!(
            matches!(frames.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "duplicate NEW emitted END for the existing stream"
        );
        assert_eq!(writer.capacity(), writer.max_capacity());
    }
}

#[tokio::test]
async fn reverse_identity_end_seals_input_until_the_original_owner_retires() {
    for end in [false, true] {
        let pool = super::tests::test_bridge_pool(30);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let routes = ReadSubMap::default();
        let (writer, _frames) = mpsc::channel(4);
        let (sender, mut receiver) = mpsc::channel(2);
        let lease = admission::Lease::register(&pool, worker, &routes, 12, sender, 4)
            .expect("register live route");
        let mut frame = frame_for(MuxStatus::End, 12);
        if !end {
            receiver.close();
            frame.status = MuxStatus::Keep;
            frame.opt = MUX_OPT_DATA;
            frame.payload = Some(vec![1]);
        }
        pool.dispatch_bridge_business_frame(
            worker,
            frame,
            &routes,
            &writer,
            None,
            &CancellationToken::new(),
            &Arc::new(AtomicBool::new(false)),
        )
        .await;
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        let (other, _other_rx) = mpsc::channel(1);
        let retry = admission::Lease::register(&pool, worker, &routes, 12, other.clone(), 4);
        assert!(
            matches!(retry, Err(admission::Refused::Duplicate)),
            "the old response writer is still draining"
        );
        drop(lease);
        let next = admission::Lease::register(&pool, worker, &routes, 12, other, 4)
            .expect("release the ID when the original owner retires");
        drop(next);
    }
}

#[tokio::test]
async fn reverse_identity_terminal_and_task_both_retain_the_route() {
    for retire_task_first in [true, false] {
        let pool = super::tests::test_bridge_pool(30);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let routes = ReadSubMap::default();
        let (writer, mut frames) = mpsc::channel(4);
        let (sender, _rx) = mpsc::channel(1);
        let mut terminal = Terminal::reserve(&writer, 2).await.expect("END");
        let task = terminal
            .bind(admission::Lease::register(&pool, worker, &routes, 2, sender, 4).expect("lease"));
        routes.close_input(2, None);
        if retire_task_first {
            drop(task);
            assert!(routes.owns(2));
            drop(terminal);
        } else {
            drop(terminal);
            assert!(routes.owns(2));
            drop(task);
        }
        assert!(!routes.owns(2));
        let frame = frames.try_recv().expect("END before release");
        assert_eq!(
            (frame.session_id, frame.status, frame.opt),
            (2, MuxStatus::End, 0)
        );
        assert!(frames.try_recv().is_err());
    }
}

#[tokio::test]
async fn failed_or_abandoned_bridge_substreams_use_the_reserved_terminal() {
    for rejected in [true, false] {
        let (tx, mut rx) = mpsc::channel(2);
        let terminal = Terminal::reserve(&tx, 34).await.expect("terminal");
        let mut writer = BridgeTcpWriteHalf::new(tx.clone(), terminal, Some(16_368));
        let data = vec![11; 16_368];
        assert_eq!(writer.write(&data).await.expect("short write"), 8192);
        {
            let write = writer.write(&data);
            tokio::pin!(write);
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        if rejected {
            writer.reject();
        }
        drop(writer);
        let first = rx.try_recv().expect("initial data");
        assert_eq!(first.payload.as_deref(), Some(&data[..8192]));
        let end = rx.try_recv().expect("END");
        assert_eq!((end.status, end.session_id), (MuxStatus::End, 34));
        assert_eq!(end.opt, if rejected { MUX_OPT_ERROR } else { 0 });
        assert_eq!(tx.capacity(), tx.max_capacity());
    }
}

#[tokio::test]
async fn saturated_bridge_emits_exactly_one_end_and_no_later_payload() {
    let (tx, mut rx) = mpsc::channel(2);
    let end = Terminal::reserve(&tx, 19).await.expect("reserve terminal");
    let mut writer = BridgeTcpWriteHalf::new(tx.clone(), end, None);
    let mut reserved = Vec::new();
    while let Ok(permit) = tx.clone().try_reserve_owned() {
        reserved.push(permit);
    }
    writer
        .shutdown()
        .await
        .expect("reserve END before data pressure");
    writer.shutdown().await.expect("idempotent END");
    let end = rx.try_recv().expect("END must be in the writer queue");
    assert_eq!(
        (end.session_id, end.status, end.opt),
        (19, MuxStatus::End, 0)
    );
    drop(reserved);
    assert_eq!(
        writer
            .write(b"late")
            .await
            .expect_err("write after END")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    drop(writer);
    assert!(rx.try_recv().is_err());
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn a_udp_end_releases_the_idle_downlink_without_an_extra_datagram() {
    let (peer, input) = mpsc::channel(1);
    let (output, mut receiver) = mpsc::channel(1);
    let connection = crate::udp_hooks::UdpConnection::from_channel(input, output);
    let (sender, upload) = mpsc::channel(1);
    let (writer, _packets) = mpsc::channel(1);
    sender.try_send(vec![7, 8, 9]).expect("single packet");
    drop(sender);
    let target = MuxTarget::reverse_control();
    let cancel = CancellationToken::new();
    let relay = relay_bridge_udp_packets(6, &target, connection, upload, &writer, &cancel);
    tokio::pin!(relay);
    let result = std::future::poll_fn(|cx| std::task::Poll::Ready(relay.as_mut().poll(cx))).await;
    assert_eq!(receiver.try_recv().expect("final upload packet"), [7, 8, 9]);
    assert!(
        matches!(result, std::task::Poll::Ready((3, 0, true))),
        "idle UDP reader kept the session alive"
    );
    assert!(peer.is_closed());
}
