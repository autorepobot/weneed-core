// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::outbound_mux_pool::read_forward_mux_frame;
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn shutdown_orders_data_before_a_single_physical_end() {
    let (tx, rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let ends = EndQueue::default();
    let mut output = MuxNatWriteAdapter::new(19, tx, cancel.clone(), ends.clone());
    output
        .write_all(b"last")
        .await
        .expect("submit the DATA prefix");
    output.shutdown().await.expect("request END");
    output.finish();
    drop(output);
    let (wire, mut peer) = tokio::io::duplex(64);
    tokio::time::timeout(
        Duration::from_secs(30),
        run(wire, rx, cancel, CancellationToken::new(), ends.clone()),
    )
    .await
    .expect("writer must exit")
    .expect("flush DATA and END");
    let first = read_forward_mux_frame(&mut peer)
        .await
        .expect("read DATA")
        .0;
    assert_eq!((first.status, first.session_id), (MuxStatus::Keep, 19));
    assert_eq!(first.payload.as_deref(), Some(b"last".as_slice()));
    let last = read_forward_mux_frame(&mut peer).await.expect("read END").0;
    assert_eq!((last.status, last.session_id), (MuxStatus::End, 19));
    assert_eq!(peer.read(&mut [0]).await.expect("no duplicate END"), 0);
    assert!(!ends.contains(19));
}

#[tokio::test]
async fn stalled_tcp_shutdown_keeps_its_reservation_and_fails_the_wire() {
    let (tx, rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let ends = EndQueue::default();
    let mut output = MuxNatWriteAdapter::new(19, tx, cancel.clone(), ends.clone());
    output.shutdown().await.expect("request normal END");
    output.finish();
    drop(output);
    assert!(ends.contains(19));
    let (wire, mut peer) = tokio::io::duplex(1);
    let task = run(wire, rx, cancel, CancellationToken::new(), ends.clone());
    tokio::pin!(task);
    let error = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            result=&mut task=>panic!("writer terminated before sending END: {result:?}"),
            first=peer.read_u8()=>{first.expect("partial terminal");}
        }
        task.await.expect_err("blocked terminal must fail")
    })
    .await
    .expect("the END deadline includes the physical write");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(ends.contains(19));
}

#[tokio::test]
async fn shutdown_reports_a_lost_or_saturated_wire() {
    let (tx, rx) = mpsc::channel(1);
    let ends = EndQueue::default();
    let mut output = MuxNatWriteAdapter::new(7, tx.clone(), CancellationToken::new(), ends.clone());
    for _ in 0..crate::outbound_mux_pool::MUX_WRITER_CAP {
        ends.enqueue(8);
    }
    let error = output.shutdown().await.expect_err("no control capacity");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    drop(rx);
    let mut lost = MuxNatWriteAdapter::new(9, tx, CancellationToken::new(), EndQueue::default());
    assert_eq!(
        lost.shutdown().await.expect_err("no writer").kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn ownership_pending_write_waits_for_capacity_or_cancellation() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Signals(AtomicUsize);
    impl Wake for Signals {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    for cancel_wait in [false, true] {
        let (tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let mut output = MuxNatWriteAdapter::new(19, tx, cancel.clone(), EndQueue::default());
        output.write_all(b"first").await.expect("fill one slot");
        let signals = Arc::new(Signals::default());
        let waker = Waker::from(Arc::clone(&signals));
        let mut cx = Context::from_waker(&waker);
        assert!(
            Pin::new(&mut output)
                .poll_write(&mut cx, b"second")
                .is_pending()
        );
        assert_eq!(signals.0.load(Ordering::Relaxed), 0, "no self wake");
        if cancel_wait {
            cancel.cancel();
        } else {
            drop(rx.try_recv().expect("release capacity"));
        }
        assert!(
            signals.0.load(Ordering::Relaxed) > 0,
            "missing notification"
        );
        let Poll::Ready(result) = Pin::new(&mut output).poll_write(&mut cx, b"second") else {
            panic!("writer did not resume after notification");
        };
        if cancel_wait {
            assert_eq!(
                result.expect_err("cancelled").kind(),
                io::ErrorKind::Interrupted
            );
        } else {
            assert_eq!(result.expect("slot reserved"), 6);
        }
        assert_eq!(rx.len(), 1, "exactly one queued frame");
    }
}
