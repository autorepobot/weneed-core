// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{IoState, ProbeIo, RustlsAsyncStream, established, take_wire};
use std::io::{self, IoSlice, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};

struct Endpoint {
    io: ProbeIo,
    vectored: bool,
    gathers: usize,
}

impl AsyncRead for Endpoint {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl AsyncWrite for Endpoint {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, slices: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        assert!(self.vectored);
        assert_eq!(slices.len(), 2);
        self.gathers += 1;
        let data: Vec<u8> = slices.iter().flat_map(|slice| slice.iter().copied()).collect();
        Pin::new(&mut self.io).poll_write(cx, &data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

const LAST: &[u8] = b"0\r\n\r\n";

#[tokio::test]
async fn final_tls_data_and_notification_survive_short_writes_and_pending() {
    for (vectored, allowance) in [(false, usize::MAX), (true, usize::MAX), (true, 0), (true, 1), (true, 26), (true, 28)] {
        let (mut client, server) = established();
        let state = Arc::new(Mutex::new(IoState {
            write_limit: usize::MAX,
            write_allowance: allowance,
            ..IoState::default()
        }));
        let io = Endpoint { io: ProbeIo(Arc::clone(&state)), vectored, gathers: 0 };
        let mut tls = RustlsAsyncStream::new(io, server);
        tls.enable_explicit_flush();
        tls.write_all(LAST).await.expect("accept final chunk");
        assert_eq!(state.lock().expect("state").writes, 0);
        if allowance != usize::MAX {
            std::future::poll_fn(|cx| {
                assert!(Pin::new(&mut tls).poll_shutdown(cx).is_pending());
                Poll::Ready(())
            }).await;
            let before = tls.closure_snapshot();
            assert!(before.local_close_notify_queued_at.is_some());
            assert!(before.local_close_notify_flushed_at.is_none());
            let mut owner = state.lock().expect("state");
            assert_eq!(owner.outgoing.len(), allowance);
            owner.write_allowance = usize::MAX;
        }
        tls.shutdown().await.expect("complete pending close");
        let receipt = tls.closure_snapshot();
        assert!(receipt.local_close_notify_flushed_at.is_some());
        assert!(receipt.local_shutdown_at.is_some());
        assert!(receipt.first_failure.is_none());
        assert_eq!(tls.inner_ref().gathers > 0, vectored);
        if allowance == usize::MAX {
            assert_eq!(state.lock().expect("state").writes, if vectored { 1 } else { 2 });
        }
        let wire = take_wire(&state);
        let mut remaining = wire.as_slice();
        let mut records = 0;
        while !remaining.is_empty() {
            let size = 5 + usize::from(u16::from_be_bytes([remaining[3], remaining[4]]));
            let (mut frame, tail) = remaining.split_at(size);
            assert_eq!(client.read_tls(&mut frame).expect("TLS record"), size);
            let closed = client.process_new_packets().expect("authenticated record").peer_has_closed();
            assert_eq!(closed, records == 1);
            remaining = tail;
            records += 1;
        }
        assert_eq!(records, 2);
        let mut data = Vec::new();
        client.reader().read_to_end(&mut data).expect("authenticated EOF");
        assert_eq!(data, LAST);
    }
}

#[tokio::test]
async fn ordinary_tls_keeps_eager_writes_and_explicit_flush_still_reports_failure() {
    for explicit in [true, false] {
        let (_client, server) = established();
        let state = Arc::new(Mutex::new(IoState::default()));
        let mut tls = RustlsAsyncStream::new(ProbeIo(Arc::clone(&state)), server);
        if explicit {
            tls.enable_explicit_flush();
        }
        tls.write_all(b"message").await.expect("send body");
        assert_eq!(state.lock().expect("state").writes == 0, explicit);
        tls.flush().await.expect("flush ordinary data");
        assert!(state.lock().expect("state").writes > 0);
        state.lock().expect("state").write_error = Some(io::ErrorKind::ConnectionReset.into());
        if explicit {
            tls.write_all(LAST).await.expect("queue final bytes");
        }
        let error = tls.shutdown().await.expect_err("preserve the local error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(tls.closure_snapshot().local_close_notify_flushed_at.is_none());
    }
}
