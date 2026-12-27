// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct PendingTerminal(Arc<AtomicUsize>);

impl ProtocolUdpWriter for PendingTerminal {
    fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Wire) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::pending())
    }
}

#[tokio::test(start_paused = true)]
async fn association_retirement_bounds_the_default_upload_terminal_and_respects_stop() {
    let calls = Arc::new(AtomicUsize::new(0));
    let make = || UdpWriter::new(Box::new(PendingTerminal(Arc::clone(&calls))));
    let stop = CancellationToken::new();
    stop.cancel();
    make().retire(&stop).await;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let error = make().finish_association().await.expect_err("stalled terminal");
    assert_eq!(error, UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let interrupt = CancellationToken::new();
    let retirement = make().retire(&interrupt);
    tokio::pin!(retirement);
    std::future::poll_fn(|cx| {
        assert!(retirement.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    }).await;
    interrupt.cancel();
    std::future::poll_fn(|cx| retirement.as_mut().poll(cx)).await;
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}
