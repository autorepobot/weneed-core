// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

struct GatedClose {
    started: CancellationToken,
    dropped: CancellationToken,
    calls: Arc<AtomicUsize>,
}

impl Drop for GatedClose {
    fn drop(&mut self) {
        self.dropped.cancel();
    }
}

impl ProtocolMultiTargetUdpWriter for GatedClose {
    fn send_to<'a>(
        &'a mut self,
        _: &'a Destination,
        _: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Unsupported)))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.cancel();
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn revocation_preempts_a_blocked_close_and_prevents_new_close_requests() {
    for in_flight in [false, true] {
        let started = CancellationToken::new();
        let dropped = CancellationToken::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let pump: Box<dyn ProtocolMultiTargetUdpWriter> = Box::new(GatedClose {
            started: started.clone(),
            dropped: dropped.clone(),
            calls: Arc::clone(&calls),
        });
        let stop = CancellationToken::new();
        let group = GroupCancellation::from_tokens(vec![stop.clone()]).expect("selection");
        let mut owner = SelectedWriter::new(pump, group);
        let cancel = async {
            if in_flight {
                started.cancelled().await;
            }
            stop.cancel();
        };
        let cancelled = Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
        tokio::time::timeout(Duration::from_secs(30), async {
            let ((), result) = tokio::join!(biased; cancel, owner.close());
            assert_eq!(result, cancelled);
            assert!(dropped.is_cancelled(), "revoked writer must release its carrier");
            assert_eq!(owner.close().await, cancelled);
        }).await.expect("closing must observe membership changes");
        assert_eq!(calls.load(Ordering::SeqCst), usize::from(in_flight));
    }
}
