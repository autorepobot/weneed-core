// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Wake, Waker};
use tokio::io::AsyncReadExt;

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn ownership_regression_same_task_read_wakes_a_parked_flush() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("listen");
    let (socket, peer) = tokio::join!(
        TcpStream::connect(listener.local_addr().expect("address")),
        listener.accept()
    );
    let _peer = peer.expect("peer");
    let mut stream = AntiDpiTcpStream::new(
        socket.expect("connected"),
        AntiDpiTcpConfig {
            fragment: None,
            tls_spoof: None,
            is_direct: true,
            spoof_bind: TcpSpoofBindContext::default(),
        },
    );
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);
    let gate = Arc::new(AtomicBool::new(false));
    let released = Arc::clone(&gate);
    let accepted = stream.writer.poll_submit(&mut cx, 1, |writer| async move {
        std::future::poll_fn(|_| {
            if released.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        (writer, Ok(()))
    });
    assert!(matches!(accepted, Poll::Ready(Ok(1))));
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    gate.store(true, Ordering::Release);
    let mut data = [0; 1];
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut cx, &mut ReadBuf::new(&mut data))
            .is_pending()
    );
    assert!(
        signal.0.load(Ordering::Acquire),
        "the other branch must be scheduled"
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
}

#[tokio::test]
async fn both_halves_observe_pending_completion_without_crediting_a_new_slice() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("listener");
        let (client, peer) = tokio::join!(
            TcpStream::connect(listener.local_addr().expect("address")),
            listener.accept(),
        );
        let (mut peer, _) = peer.expect("accept");
        let mut stream = AntiDpiTcpStream::new(
            client.expect("connect"),
            AntiDpiTcpConfig {
                fragment: None,
                tls_spoof: None,
                is_direct: true,
                spoof_bind: TcpSpoofBindContext::default(),
            },
        );
        let (release, gate) = tokio::sync::oneshot::channel();
        let read_flag = Arc::new(Signal::default());
        let write_flag = Arc::new(Signal::default());
        let read_waker = Waker::from(Arc::clone(&read_flag));
        let write_waker = Waker::from(Arc::clone(&write_flag));
        {
            let mut cx = Context::from_waker(&write_waker);
            let staged = stream.writer.poll_submit(&mut cx, 5, |mut io| async move {
                gate.await.expect("release old write");
                let result = io.write_all(b"first").await;
                (io, result)
            });
            assert!(matches!(staged, Poll::Ready(Ok(5))));
            assert!(
                Pin::new(&mut stream)
                    .poll_write(&mut cx, b"cancelled")
                    .is_pending()
            );
            assert_eq!(stream.write_index, 0);
            let mut cx = Context::from_waker(&read_waker);
            let mut buf = [0; 1];
            assert!(
                Pin::new(&mut stream)
                    .poll_read(&mut cx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
        }
        release.send(()).expect("wake gate");
        assert!(write_flag.0.load(Ordering::Acquire));
        assert!(read_flag.0.load(Ordering::Acquire));
        assert_eq!(
            stream
                .write_vectored(&[io::IoSlice::new(b""), io::IoSlice::new(b"!")])
                .await
                .expect("write another slice"),
            1
        );
        assert_eq!(stream.write_index, 1);
        assert_eq!(stream.write(&[]).await.expect("empty"), 0);
        assert_eq!(stream.write_index, 1);
        stream.shutdown().await.expect("shutdown");
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.expect("wire");
        assert_eq!(actual, b"first!");
    })
    .await
    .expect("both write and read waiters must progress");
}
