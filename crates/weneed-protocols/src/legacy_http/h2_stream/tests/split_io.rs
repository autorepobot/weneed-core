// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct Events(AtomicUsize);

impl Wake for Events {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn pair() -> (ClientIo, tokio::io::DuplexStream) {
    let (client, mut peer) = tokio::io::duplex(8192);
    let cfg = plan();
    let (opened, ()) = tokio::join!(
        ClientIo::open(RawIo::TestStream(client), true, &cfg),
        async {
            let mut preface = [0; 24];
            peer.read_exact(&mut preface).await.expect("client preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
                .await
                .expect("SETTINGS and response");
        }
    );
    (opened.expect("HTTP/2 open"), peer)
}

#[tokio::test]
async fn reading_on_another_task_cannot_hide_space_in_the_upload_driver() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut io, mut peer) = pair().await;
        let read = Arc::new(Events::default());
        let send = Arc::new(Events::default());
        let reader = Waker::from(Arc::clone(&read));
        let writer = Waker::from(Arc::clone(&send));
        let input = vec![0x35; 16_384];
        let mut writer_ctx = Context::from_waker(&writer);
        let accepted = Pin::new(&mut io).poll_write(&mut writer_ctx, &input);
        assert!(
            matches!(accepted, Poll::Ready(Ok(n)) if n > 8192),
            "accepted: {accepted:?}"
        );
        assert!(Pin::new(&mut io).poll_flush(&mut writer_ctx).is_pending());
        let mut scratch = [0; 1];
        let mut out = ReadBuf::new(&mut scratch);
        assert!(
            Pin::new(&mut io)
                .poll_read(&mut Context::from_waker(&reader), &mut out)
                .is_pending()
        );
        let before = send.0.load(Ordering::SeqCst);
        let mut bytes = vec![0; 8192];
        peer.read_exact(&mut bytes)
            .await
            .expect("make transport writable");
        assert!(
            send.0.load(Ordering::SeqCst) > before,
            "reader displaced the blocked upload"
        );
    })
    .await
    .expect("independent upload wake");
}

#[tokio::test]
async fn flush_from_another_task_cannot_steal_the_readers_connection_wake() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut io, mut peer) = pair().await;
        let read = Arc::new(Events::default());
        let send = Arc::new(Events::default());
        let reader = Waker::from(Arc::clone(&read));
        let writer = Waker::from(Arc::clone(&send));
        for value in [11, 29, 43] {
            let mut scratch = [0; 1];
            let mut out = ReadBuf::new(&mut scratch);
            assert!(
                Pin::new(&mut io)
                    .poll_read(&mut Context::from_waker(&reader), &mut out)
                    .is_pending()
            );
            let flushed = Pin::new(&mut io).poll_flush(&mut Context::from_waker(&writer));
            assert!(
                matches!(flushed, Poll::Ready(Ok(()))),
                "idle flush: {flushed:?}"
            );
            let before = read.0.load(Ordering::SeqCst);
            peer.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 1, value])
                .await
                .expect("unprompted data");
            assert!(
                read.0.load(Ordering::SeqCst) > before,
                "reader was never scheduled after the other half flushed"
            );
            io.read_exact(&mut scratch)
                .await
                .expect("progress without any new upload");
            assert_eq!(scratch, [value]);
        }
    })
    .await
    .expect("independent driver progress");
}
