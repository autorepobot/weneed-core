// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::tests::test_portal_pool;
use super::*;
use crate::native_socks_transport::NativeSocksWrite;
use crate::vless_reverse::wire::MAX_MUX_TCP_CHUNK;
use std::task::Poll;

async fn single_slot() -> (
    ReverseStreamWriter,
    mpsc::Receiver<MuxFrame>,
    Arc<Substreams>,
) {
    let mut ledger = WorkerPoolLedger::new(1, 1);
    let worker = ledger.register_active();
    let (id, _) = ledger.claim(worker).expect("active worker");
    let table = Arc::new(Substreams::new(
        worker,
        Arc::new(Mutex::new(ledger)),
        Arc::new(DrainSignal::default()),
        Some(16_368),
    ));
    let (tx, rx) = mpsc::channel(3);
    let slots = table.reserve(&tx).await.expect("opening and terminal");
    let opened = table.publish(
        slots,
        MuxFrame {
            session_id: id,
            status: MuxStatus::New,
            opt: 0,
            target: Some(MuxTarget::reverse_control()),
            endpoints: None,
            payload: None,
        },
    );
    let writer = ReverseStreamWriter {
        session_id: id,
        writer_tx: opened.writer,
        closer: opened.closer,
        cancel: CancellationToken::new(),
        end_at: None,
        pair_payload_cap: opened.pair_payload_cap,
    };
    (writer, rx, table)
}

#[tokio::test]
async fn reverse_identity_malformed_new_does_not_close_control_or_a_live_stream() {
    use crate::vless_reverse::wire::{MUX_OPT_ERROR, MuxAddr, MuxNet, encode_mux_frame};
    let (active, _pending, table) = single_slot().await;
    let mut wire = Vec::new();
    for id in [CONTROL_SESSION_ID, active.session_id, 99] {
        wire.extend(
            encode_mux_frame(&MuxFrame {
                session_id: id,
                status: MuxStatus::New,
                opt: 0,
                target: Some(MuxTarget {
                    net: MuxNet::Tcp,
                    port: 443,
                    addr: MuxAddr::Ipv4([127, 0, 0, 1]),
                }),
                endpoints: None,
                payload: None,
            })
            .expect("business NEW"),
        );
    }
    let (writer, mut frames) = mpsc::channel(4);
    PortalPool::run_portal_worker_read(
        WorkerReadHalf::Plain {
            prefix: wire,
            prefix_off: 0,
            io: Box::pin(tokio::io::empty()),
        },
        Arc::clone(&table),
        writer,
        (CancellationToken::new(), CancellationToken::new()),
    )
    .await;
    let denied = frames.try_recv().expect("reject unrecognized ID");
    assert_eq!(
        (denied.session_id, denied.status, denied.opt),
        (99, MuxStatus::End, MUX_OPT_ERROR)
    );
    assert!(frames.try_recv().is_err());
    assert!(table.sender(active.session_id).is_some());
}

#[tokio::test]
async fn a_single_free_slot_returns_a_short_write_before_waiting() {
    let (mut writer, mut rx, _table) = single_slot().await;
    let input = vec![33; 16_368];
    let write = writer.write(&input);
    tokio::pin!(write);
    let result = std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
    assert!(
        matches!(result, Poll::Ready(Ok(MAX_MUX_TCP_CHUNK))),
        "write result: {result:?}"
    );
    assert_eq!(rx.try_recv().expect("opening").status, MuxStatus::New);
    let frame = rx.try_recv().expect("one data frame");
    assert_eq!(frame.payload.as_deref(), Some(&input[..MAX_MUX_TCP_CHUNK]));
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn a_remote_end_cannot_authorize_a_parked_write() {
    let (mut writer, mut rx, table) = single_slot().await;
    let id = writer.session_id;
    let held = writer
        .writer_tx
        .clone()
        .try_reserve_owned()
        .expect("last slot");
    let write = writer.write(b"stale");
    tokio::pin!(write);
    std::future::poll_fn(|cx| {
        assert!(write.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    table.finish(id, false);
    let result = tokio::time::timeout(Duration::from_secs(20), write)
        .await
        .expect("end wakes writer");
    assert_eq!(
        result.expect_err("write after peer END").kind(),
        io::ErrorKind::BrokenPipe
    );
    drop(held);
    assert_eq!(rx.try_recv().expect("opening").status, MuxStatus::New);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn local_cancellation_interrupts_a_parked_datagram_without_enqueuing_data() {
    let (writer, mut rx, _table) = single_slot().await;
    let mut datagrams = super::super::streams::ReverseUdpWriter {
        session_id: writer.session_id,
        writer_tx: writer.writer_tx,
        target: MuxTarget::reverse_control(),
        closer: writer.closer,
        cancel: writer.cancel,
    };
    let held = datagrams
        .writer_tx
        .clone()
        .try_reserve_owned()
        .expect("last slot");
    let cancel = datagrams.cancel.clone();
    {
        let send = datagrams.send(b"cancel me");
        tokio::pin!(send);
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(20), send)
            .await
            .expect("cancel wake");
        assert_eq!(
            result.expect_err("cancel UDP").kind(),
            io::ErrorKind::Interrupted
        );
    }
    datagrams.close();
    drop(held);
    assert_eq!(rx.try_recv().expect("open").status, MuxStatus::New);
    assert_eq!(rx.try_recv().expect("end").status, MuxStatus::End);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn an_unpolled_worker_must_release_its_publication() {
    let pool = test_portal_pool(30);
    let (stream, _peer) = tokio::io::duplex(512);
    let (reader, writer) = tokio::io::split(stream);
    let worker = pool.prepare_worker(
        [0x42; 16],
        WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(reader),
        },
        WorkerWriteHalf::Plain {
            io: Box::pin(writer),
            carrier_write_budget: None,
        },
        None,
        CancellationToken::new(),
    );
    assert_eq!(pool.0.workers.lock().expect("workers").len(), 1);
    drop(worker);
    assert!(pool.0.workers.lock().expect("workers").is_empty());
    assert_eq!(
        pool.0.ledger.lock().expect("ledger").all_ids(),
        Vec::<u64>::new()
    );
    pool.begin_shutdown();
    let result = pool.finish_shutdown(CloseBudget {
        start: Instant::now(),
        limit: Duration::from_secs(20),
        trigger: DrainTrigger::Shutdown {
            shutdown_drain_secs: 0,
        },
    });
    assert!(result.clean(), "{result:?}");
}
