// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Two tasks can poll a single `PacketIo` through split read and write halves.
use super::*;
use std::task::{Wake, Waker};
use weneed_xhttp::xhttp_client_request::XhttpClientMode;

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn completed_get_cannot_take_the_pending_post_shutdown_waker() {
    let pool = client_with(1, 3, |cfg| cfg["xmux"]["maxReuseTimes"] = 1.into());
    let tasks = Arc::new(XhttpTcpTasks::new());
    let mut slot = pool.reserve(address(), None, true, &tasks).expect("slot");
    let mut peer = idle_post(&slot.entry);
    let batch = slot.end_upload().expect("retiring POST");
    let flights = PacketFlights::new(NonZeroUsize::MIN);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let closing = Box::pin(async move {
        rx.await.expect("release");
        batch.finish().await;
    });
    let mut stream = PacketIo {
        session: crate::vless_raw_io::XhttpSessionMetadata::new(
            XhttpClientMode::PacketUp,
            "one",
            Some(Arc::clone(&flights)),
        ),
        reader: Box::new(tokio::io::empty()),
        state: SendState::Closed,
        max_payload: 16,
        path: None,
        flights,
        slot,
        download_finished: false,
        retirement: Some(retirement::PendingClose::new(Half::Upload, closing)),
    };
    let written = Arc::<Signal>::default();
    let read = Arc::<Signal>::default();
    let w = Waker::from(Arc::clone(&written));
    let r = Waker::from(Arc::clone(&read));
    let mut writer = Context::from_waker(&w);
    let mut reader = Context::from_waker(&r);
    assert!(
        Pin::new(&mut stream)
            .poll_shutdown(&mut writer)
            .is_pending()
    );
    let mut byte = [0];
    let mut output = ReadBuf::new(&mut byte);
    let end = Pin::new(&mut stream).poll_read(&mut reader, &mut output);
    tx.send(()).expect("retirement is still held");
    assert!(
        written.0.load(Ordering::SeqCst) > 0,
        "shutdown lost its wake to the GET reader"
    );
    assert!(matches!(end, Poll::Ready(Ok(()))) && output.filled().is_empty());
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut writer),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(locked(&stream.slot.entry.state).busy_uploads, 0);
    assert_eq!(peer.read(&mut [0]).await.expect("peer closed"), 0);
}

#[tokio::test]
async fn unused_reservation_retires_excess_capacity_on_its_original_tasks() {
    let pool = client(1, 3);
    let owner = Arc::new(XhttpTcpTasks::new());
    let first = pool
        .reserve(address(), None, true, &owner)
        .expect("initial slot");
    let entry = first.entry.clone();
    let mut a = idle_post(&entry);
    let mut b = idle_post(&entry);
    let pending = pool
        .reserve(address(), None, true, &owner)
        .expect("second slot");
    assert_eq!(locked(&entry.state).busy_uploads, 1);
    assert_eq!(locked(&entry.state).idle_uploads.len(), 1);
    drop(pending);
    assert_eq!(
        owner.snapshot().started,
        1,
        "reservation cancelled before opening the GET"
    );
    let other = Arc::new(XhttpTcpTasks::new());
    assert!(pool.reserve(address(), None, true, &other).is_err());
    drop(first);
    assert!(owner.shutdown(LOOPBACK_TIMEOUT).await);
    assert_eq!(owner.snapshot().joined, 2);
    assert_eq!(locked(&entry.state).busy_uploads, 0);
    assert_eq!(locked(&entry.state).flows, 0);
    assert_eq!(a.read(&mut [0]).await.expect("first released"), 0);
    assert_eq!(b.read(&mut [0]).await.expect("second released"), 0);
}

#[tokio::test]
async fn an_unconfirmed_post_and_a_bad_status_still_fail() {
    let pool = client(1, 2);
    let tasks = Arc::new(XhttpTcpTasks::new());
    let slot = pool
        .reserve(address(), None, true, &tasks)
        .expect("one slot");
    for response in [
        &b""[..],
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (io, mut peer) = tokio::io::duplex(512);
        let mut post = slot
            .entry
            .checkout(pool.pool.xmux, async { Ok(RawIo::TestStream(io)) })
            .await
            .expect("socket");
        post.state = PostState::Submitted;
        peer.write_all(response).await.expect("response");
        peer.shutdown().await.expect("end response");
        let failure = post
            .finish("POST".into(), true, LOOPBACK_TIMEOUT)
            .await
            .expect_err("no acknowledgement");
        if !response.is_empty() {
            assert_eq!(failure.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(locked(&slot.entry.state).busy_uploads, 0);
    }
}
