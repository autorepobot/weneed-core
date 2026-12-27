// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::oneshot;
use weneed_routing_core::{Host, Network};

const LIMIT: Duration = Duration::from_secs(12);

struct PausedTransport {
    flush: bool,
    entered: Option<oneshot::Sender<()>>,
}

impl PausedTransport {
    fn block(&mut self) -> Poll<io::Result<()>> {
        if let Some(ready) = self.entered.take()
            && ready.send(()).is_err()
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Pending
    }
}

impl AsyncRead for PausedTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for PausedTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush {
            self.block()
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.block()
    }
}

#[tokio::test]
async fn carrier_cancel_can_interrupt_flush_and_shutdown() {
    for flush in [true, false] {
        tokio::time::timeout(LIMIT, async {
            let (entered, ready) = oneshot::channel();
            let session = MuxCoolClientSession::start(
                PausedTransport {
                    flush,
                    entered: Some(entered),
                },
                #[cfg(feature = "udp-relay")]
                None,
                CancellationToken::new(),
            );
            let target = RouteDest::new(
                Network::Tcp,
                Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
                443,
            );
            drop(session.open_tcp(&target).await.expect("open substream"));
            let drain = session.drain_writer();
            tokio::pin!(drain);
            tokio::select! {
                result = ready => result.expect("blocked operation entered"),
                () = &mut drain => panic!("transport cannot complete"),
            }
            session.cancel.cancel();
            drain.await;
            assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
            assert!(session.tasks.lock().await.is_empty());
        })
        .await
        .expect("cancellation covers the entire writer lifetime");
    }
}

#[tokio::test]
async fn unexpected_worker_abort_remains_visible_across_repeated_shutdown() {
    let (io, _peer) = tokio::io::duplex(128);
    let session = MuxCoolClientSession::start(
        io,
        #[cfg(feature = "udp-relay")]
        None,
        CancellationToken::new(),
    );
    session.tasks.lock().await[0].abort();
    for _ in 0..2 {
        assert!(!session.shutdown_bounded(Instant::now() + LIMIT).await);
    }
    assert!(session.tasks.lock().await.is_empty());
}
