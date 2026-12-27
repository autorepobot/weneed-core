// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CancellationToken, Duration, detour_datagram, io};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::{Instant, sleep};
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter, UdpDispatchError, UdpReader, UdpWriter};

struct Reply(bool);
impl ProtocolUdpReader for Reply {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            if !self.0 {
                return Err(UdpDispatchError::Wire);
            }
            sleep(Duration::from_millis(30)).await;
            Ok(vec![7])
        })
    }
}

struct Request(Arc<AtomicUsize>);
impl ProtocolUdpWriter for Request {
    fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Wire) })
    }

    fn finish_association(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            sleep(Duration::from_secs(2)).await;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn ntp_sampling_excludes_teardown_and_preserves_stop_and_the_original_deadline() {
    let count = Arc::new(AtomicUsize::new(0));
    let pair = |reply| (
        UdpReader::new(Box::new(Reply(reply))),
        UdpWriter::new(Box::new(Request(Arc::clone(&count)))),
    );
    let stop = CancellationToken::new();
    let until = || Instant::now() + Duration::from_secs(10);
    let (reply, elapsed) = detour_datagram(pair(true), b"query", until(), &stop).await.expect("sample");
    assert_eq!(reply, [7]);
    assert!(elapsed >= Duration::from_millis(30) && elapsed < Duration::from_secs(1));
    assert_eq!(count.load(Ordering::Relaxed), 2);
    let limit = Instant::now() + Duration::from_secs(1);
    let result = detour_datagram(pair(true), b"query", limit, &stop).await.expect_err("close timed out");
    assert_eq!(result.kind(), io::ErrorKind::TimedOut);
    assert_eq!(count.load(Ordering::Relaxed), 4);
    let error = detour_datagram(pair(false), b"query", until(), &stop).await.expect_err("read error");
    assert!(error.to_string().contains("recv failed"));
    assert_eq!(count.load(Ordering::Relaxed), 5);
    stop.cancel();
    let result = detour_datagram(pair(true), b"query", until(), &stop).await.expect_err("already stopped");
    assert_eq!(result.kind(), io::ErrorKind::Interrupted);
    assert_eq!(count.load(Ordering::Relaxed), 5);
}
