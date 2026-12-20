// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::tests::test_bridge_pool;
use super::*;
use crate::vless_reverse::wire::encode_mux_frame;
use tokio::io::{AsyncWriteExt, DuplexStream, ReadBuf};

/// Signal only after the prefix has been consumed and the reader needs more input.
struct ObservedRead {
    socket: DuplexStream,
    blocked: Arc<Notify>,
}

impl AsyncRead for ObservedRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let result = Pin::new(&mut self.socket).poll_read(cx, output);
        if result.is_pending() {
            self.blocked.notify_one();
        }
        result
    }
}

#[derive(Debug, Clone, Copy)]
enum Interruption {
    Shutdown,
    SiblingRetired,
}

async fn check_partial_frame(cut: usize, event: Interruption) {
    let pool = test_bridge_pool(30);
    let (worker, sibling) = {
        let mut ledger = pool.0.ledger.lock().expect("bridge ledger");
        let mut register = || {
            let id = ledger.register_connecting();
            assert!(ledger.mark_active(id));
            assert!(ledger.record_incoming_substream(id));
            id
        };
        (register(), register())
    };
    let payload = b"preserve the frame across a drain wakeup";
    let wire = encode_mux_frame(&MuxFrame {
        session_id: 2,
        status: MuxStatus::Keep,
        opt: MUX_OPT_DATA,
        target: None,
        endpoints: None,
        payload: Some(payload.to_vec()),
    })
    .expect("encode business frame");
    let (prefix, tail) = wire.split_at(cut);
    let (socket, mut peer) = tokio::io::duplex(256);
    let blocked = Arc::new(Notify::new());
    let (tx, mut rx) = mpsc::channel(2);
    let (writer, _frames) = mpsc::channel(2);
    let cancel = CancellationToken::new();
    if matches!(event, Interruption::SiblingRetired) {
        pool.begin_shutdown();
    }
    let read = pool.run_bridge_read_loop(
        worker,
        WorkerReadHalf::Plain {
            prefix: prefix.to_vec(),
            prefix_off: 0,
            io: Box::pin(ObservedRead {
                socket,
                blocked: Arc::clone(&blocked),
            }),
        },
        Arc::new(Mutex::new(HashMap::from([(2, tx)]))),
        writer,
        None,
        cancel.clone(),
    );
    tokio::pin!(read);
    tokio::select! {
        biased;
        () = &mut read => panic!("worker exited before prefix was consumed"),
        () = blocked.notified() => {}
    }
    match event {
        Interruption::Shutdown => pool.begin_shutdown(),
        Interruption::SiblingRetired => {
            assert!(
                pool.0
                    .ledger
                    .lock()
                    .expect("ledger")
                    .substream_ended(sibling)
            );
            pool.0.drain_notify.notify_waiters();
        }
    }
    // Observe the drain notification before making the rest of the frame available.
    tokio::select! {
        biased;
        () = &mut read => panic!("active worker exited on {event:?} at byte {cut}"),
        () = blocked.notified() => {}
    }
    peer.write_all(tail).await.expect("send frame suffix");
    tokio::select! {
        biased;
        () = &mut read => panic!("lost the frame after {event:?} at byte {cut}"),
        received = rx.recv() => assert_eq!(received.as_deref(), Some(payload.as_slice())),
    }
    assert!(
        pool.0
            .ledger
            .lock()
            .expect("ledger")
            .substream_ended(worker)
    );
    pool.0.drain_notify.notify_waiters();
    read.await;
    assert!(!cancel.is_cancelled(), "drain should complete gracefully");
    assert!(rx.try_recv().is_err(), "a payload was delivered twice");
}

async fn check_interruptions(event: Interruption) {
    // Partial metadata length, metadata, payload length, and payload, respectively.
    for cut in [1, 3, 7, 13] {
        tokio::time::timeout(Duration::from_secs(20), check_partial_frame(cut, event))
            .await
            .unwrap_or_else(|_| panic!("worker stalled on {event:?} at byte {cut}"));
    }
}

#[tokio::test]
async fn pool_shutdown_preserves_partially_read_business_frames() {
    check_interruptions(Interruption::Shutdown).await;
}

#[tokio::test]
async fn sibling_drain_notification_preserves_partially_read_business_frames() {
    check_interruptions(Interruption::SiblingRetired).await;
}
