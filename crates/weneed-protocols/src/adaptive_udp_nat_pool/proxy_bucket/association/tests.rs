// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter};
use weneed_routing_core::Network;

mod rejection;

enum CloseBehavior {
    Finish,
    Fail,
    Stall,
}

struct Writer {
    started: Arc<tokio::sync::Notify>,
    closes: Arc<AtomicUsize>,
    close: CloseBehavior,
    hold_send: bool,
}

impl ProtocolUdpWriter for Writer {
    fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.started.notify_one();
            if self.hold_send {
                std::future::pending().await
            } else {
                Ok(())
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.closes.fetch_add(1, Ordering::Relaxed);
            match self.close {
                CloseBehavior::Finish => Ok(()),
                CloseBehavior::Fail => Err(UdpDispatchError::Io(io::ErrorKind::BrokenPipe)),
                CloseBehavior::Stall => std::future::pending().await,
            }
        })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.close()
    }
}

struct Reader(Arc<tokio::sync::Notify>);

impl ProtocolUdpReader for Reader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            self.0.notify_one();
            Ok(vec![7])
        })
    }
}

async fn exercise(close: CloseBehavior, hold_send: bool) -> Arc<PoolCounters> {
    let cancel = CancellationToken::new();
    let send = Arc::new(tokio::sync::Notify::new());
    let receive = Arc::new(tokio::sync::Notify::new());
    let closes = Arc::new(AtomicUsize::new(0));
    let writer = UdpWriter::new(Box::new(Writer {
        started: Arc::clone(&send),
        closes: Arc::clone(&closes),
        close,
        hold_send,
    }));
    let reader = UdpReader::new(Box::new(Reader(Arc::clone(&receive))));
    let (_uploads, requests) = mpsc::channel(1);
    let (replies, _receiver) = mpsc::channel(1);
    let source = Destination::new(Network::Udp, Host::Ip([127, 0, 0, 1].into()), 53);
    replies
        .try_send(AdaptiveUdpReply {
            source: source.clone(),
            payload: vec![1],
            outbound_index: 4,
        })
        .expect("saturate the downstream queue before starting the relay");
    let counters = Arc::new(PoolCounters::default());
    let path = ReplyPath {
        lifetime: None,
        outbound_index: 4,
        aliases: crate::adaptive_udp_nat_pool::aliases::ReplyScope::default(),
        max_payload: 1024,
        replies,
        counters: Arc::clone(&counters),
        last_active: Arc::new(AtomicU64::new(0)),
        bucket_active: None,
        rate_limiter: None,
        created_at: Instant::now(),
    };
    let trigger = async {
        send.notified().await;
        if !hold_send {
            receive.notified().await;
        }
        cancel.cancel();
    };
    let run = path.fixed(
        &cancel,
        FixedInput::Fallback(requests),
        crate::udp_hooks::submission::Completion::Queued.prepare(vec![3]).0.into(),
        source,
        reader,
        writer,
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(trigger, run)
    })
    .await
    .expect("cancellation should interrupt every packet wait before retiring the writer");
    assert_eq!(closes.load(Ordering::Relaxed), 1);
    counters
}

#[tokio::test(start_paused = true)]
async fn blocked_first_upload_still_finishes_the_writer() {
    let counts = exercise(CloseBehavior::Finish, true).await;
    assert_eq!(counts.proxy_close_errors.load(Ordering::Relaxed), 0);
    assert_eq!(counts.proxy_close_timeouts.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_full_reply_queue_cannot_mask_a_writer_failure() {
    let counts = exercise(CloseBehavior::Fail, false).await;
    assert_eq!(counts.proxy_close_errors.load(Ordering::Relaxed), 1);
    assert_eq!(counts.proxy_close_timeouts.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_writer_exhausts_the_close_budget_once() {
    let counts = exercise(CloseBehavior::Stall, false).await;
    assert_eq!(counts.proxy_close_errors.load(Ordering::Relaxed), 0);
    assert_eq!(counts.proxy_close_timeouts.load(Ordering::Relaxed), 1);
}
