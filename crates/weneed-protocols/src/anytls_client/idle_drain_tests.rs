// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite};
use std::task::{Context, Poll};
use tokio::io::{DuplexStream, ReadBuf};

#[derive(Clone, Copy, Debug)]
enum Close {
    Complete,
    Block,
    Revoke,
    NestedRevoke,
    Admission(crate::NetworkAdmissionError),
    Platform(crate::NetworkAdmissionError),
    Unrelated,
}

struct Wire {
    inner: DuplexStream,
    calls: Arc<AtomicUsize>,
    close: Close,
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, dst)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match self.close {
            Close::Complete => Pin::new(&mut self.inner).poll_shutdown(cx),
            Close::Block => Poll::Pending,
            Close::Revoke => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                crate::vless_raw_state::NetworkPathLeaseInvalidated,
            ))),
            Close::NestedRevoke => Poll::Ready(Err(io::Error::other(Arc::new(io::Error::other(
                crate::vless_raw_state::NetworkPathLeaseInvalidated,
            ))))),
            Close::Admission(reason) => {
                Poll::Ready(Err(io::Error::other(io::Error::other(reason))))
            }
            Close::Platform(reason) => Poll::Ready(Err(io::Error::other(
                crate::PlatformNetworkError::NetworkAdmission(reason),
            ))),
            Close::Unrelated => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "network path lease invalidated",
            ))),
        }
    }
}

struct TestPool {
    client: AnyTlsClient,
    stream: AnyTlsUploadReady,
    peer: DuplexStream,
    calls: Arc<AtomicUsize>,
    drain: IdleDrain,
    session: Arc<AnyTlsSessionInner>,
}

impl TestPool {
    async fn new(close: Close) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let signal = Arc::clone(&calls);
        let connector: AnyTlsConnector = Arc::new(move |_, _, _, _| {
            let (inner, peer) = tokio::io::duplex(128 * 1024);
            tx.send(peer).expect("peer");
            let wire = Wire {
                inner,
                close,
                calls: Arc::clone(&signal),
            };
            Box::pin(async move { Ok(AnyTlsConnection::new(Box::new(wire), None, None)) })
        });
        let client = AnyTlsClient::new(
            connector,
            Arc::new(RawCounters::default()),
            b"loopback-only",
            Duration::from_hours(1),
            Duration::from_hours(1),
            0,
        );
        let stream = client
            .open(
                TargetAddress::domain("target.example", 443).expect("address"),
                Instant::now() + Duration::from_secs(20),
                &CancellationToken::new(),
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .expect("first stream");
        let peer = rx.recv().await.expect("published connection");
        let drain = IdleDrain::new(std::iter::once(&client));
        let session = client
            .inner
            .sessions
            .lock()
            .expect("sessions")
            .values()
            .next()
            .cloned()
            .expect("owner");
        Self {
            client,
            stream,
            peer,
            calls,
            drain,
            session,
        }
    }

    async fn finish_stream(&mut self) {
        self.peer
            .write_all(&encode_frame(Command::Fin, 1, &[]).expect("FIN"))
            .await
            .expect("peer FIN");
        let mut dst = [0; 1];
        assert_eq!(
            self.stream.reader.read(&mut dst).await.expect("stream EOF"),
            0
        );
        self.stream
            .writer
            .close_session()
            .await
            .expect("return borrow");
    }

    async fn retired(&self) -> AnyTlsPoolSnapshot {
        tokio::time::timeout(Duration::from_secs(20), self.session.join())
            .await
            .expect("physical close deadline");
        assert!(!self.drain.pending());
        self.client.shutdown().await;
        self.client.observer().snapshot(0).expect("idle retirement")
    }
}

#[tokio::test(start_paused = true)]
async fn idle_drain_handles_both_release_orders_once_and_preserves_the_borrow() {
    for active in [true, false] {
        let mut pool = TestPool::new(Close::Complete).await;
        if active {
            pool.drain.begin();
            assert!(pool.drain.pending());
            assert_eq!(pool.calls.load(Ordering::Acquire), 0);
            assert_eq!(
                pool.stream
                    .writer
                    .write(b"active")
                    .await
                    .expect("finish active data"),
                6
            );
        }
        pool.finish_stream().await;
        if !active {
            assert!(pool.session.admits_new(None));
            pool.drain.begin();
        }
        pool.drain.begin();
        let stopped = pool.retired().await;
        assert!(stopped.clean());
        assert_eq!(pool.calls.load(Ordering::Acquire), 1);
        let drain = std::mem::take(&mut pool.drain);
        let view = pool.client.observer();
        drop(pool);
        assert!(view.snapshot(0).is_none());
        assert!(!drain.pending());
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_idle_shutdown_is_observable_and_revocation_is_not_retried() {
    for close in [Close::Block, Close::Revoke] {
        let mut pool = TestPool::new(close).await;
        pool.finish_stream().await;
        pool.drain.begin();
        let stopped = pool.retired().await;
        let blocked = matches!(close, Close::Block);
        assert_eq!(stopped.idle_shutdown_failures, u64::from(blocked));
        assert_eq!(stopped.clean(), !blocked);
        assert!(pool.calls.load(Ordering::Acquire) > 0);
        if !blocked {
            assert_eq!(pool.calls.load(Ordering::Acquire), 1);
        }
        assert_eq!(pool.client.inner.counters.shutdowns.values().0, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn first_borrow_idle_shutdown_matches_only_typed_path_revocations() {
    use crate::NetworkAdmissionError as Error;
    for (close, clean) in [
        (Close::Unrelated, false),
        (Close::Admission(Error::FixedInterfaceUnavailable), false),
        (
            Close::Admission(Error::FixedSourceAddressUnavailable),
            false,
        ),
        (Close::Admission(Error::InvalidSource), false),
        (Close::Admission(Error::NoDefaultPath), false),
        (Close::Admission(Error::StaleResolverScope), false),
        (Close::NestedRevoke, true),
        (Close::Admission(Error::Stopped), true),
        (Close::Admission(Error::StaleCandidate), true),
        (Close::Platform(Error::StaleCandidate), true),
        (Close::Platform(Error::InvalidSource), false),
    ] {
        let mut pool = TestPool::new(close).await;
        pool.finish_stream().await;
        pool.drain.begin();
        let stopped = pool.retired().await;
        assert_eq!(stopped.clean(), clean, "wrong classification for {close:?}");
        assert_eq!(stopped.idle_shutdown_failures, u64::from(!clean));
        assert_eq!(pool.calls.load(Ordering::Acquire), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn forced_shutdown_does_not_submit_more_io_on_an_active_borrow() {
    let pool = TestPool::new(Close::Block).await;
    pool.client.shutdown().await;
    assert!(!pool.drain.pending());
    assert_eq!(pool.calls.load(Ordering::Acquire), 0);
}
