// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Terminal Reality TLS controls registered below `reality_async`.
//! Real TLS records with controlled I/O pending. A separate duplex test provides
//! proof that Pending and wakes originate from physical bounded transport.

#![allow(clippy::similar_names, reason = "Wakers, wake counters and read contexts are separate deterministic test facts")]

use std::io::{self, Cursor, Read as _, Write as _};
use std::pin::Pin;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::task::{Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use weneed_vision_core::{FrameEncoder, VisionCommand};

use super::{
    ADAPTER_POLL_OPERATIONS, BoundedTerminalSink, RealityDirectControl,
    RustlsAsyncStream, TERMINAL_TLS_CAPACITY, TerminalTlsDrain,
    TerminalTlsOverflow, WriteFraming,
};

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}

struct ControlledIo {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    write_allowed: bool,
    flush_allowed: bool,
    reads: usize,
    write_pending: usize,
    flush_pending: usize,
    write_limit: usize,
}

impl ControlledIo {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input), output: Vec::new(),
            write_allowed: false, flush_allowed: true,
            reads: 0, write_pending: 0, flush_pending: 0,
            write_limit: usize::MAX,
        }
    }
}

impl AsyncRead for ControlledIo {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.reads += 1;
        let count = self.input.read(output.initialize_unfilled())?;
        output.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ControlledIo {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        if !self.write_allowed {
            self.write_pending += 1;
            return Poll::Pending;
        }
        let count = input.len().min(self.write_limit);
        self.output.extend_from_slice(&input[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush_allowed {
            Poll::Ready(Ok(()))
        } else {
            self.flush_pending += 1;
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn direct_frame() -> Vec<u8> {
    let mut encoder = FrameEncoder::new(*b"terminal-pending");
    let frame = encoder.prepare(b"last-framed-body", 0, VisionCommand::Direct).unwrap();
    let operation = frame.operation();
    let bytes = frame.into_bytes();
    encoder.complete_write(operation).unwrap();
    bytes
}

#[test]
fn pending_terminal_tls_keeps_real_peer_ku_off_frozen_fifo_and_socket() {
    let (client, mut peer) = super::direct_tests::established_tls_pair();
    let mut incoming = Vec::new();
    for _ in 0..128 {
        peer.refresh_traffic_keys().unwrap();
        peer.writer().write_all(b"x").unwrap();
        while peer.wants_write() { peer.write_tls(&mut incoming).unwrap(); }
    }
    let mut stream = RustlsAsyncStream::new(ControlledIo::new(incoming), client);
    let control = RealityDirectControl::default();
    stream.state.direct_control = Some(control.clone());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut context = Context::from_waker(&waker);
    let frame = direct_frame();
    assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &frame), Poll::Ready(Ok(count)) if count == frame.len()));
    control.request_write();
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    assert_eq!(stream.state.write_framing, WriteFraming::TerminalTlsDrain);
    let terminal = stream.state.terminal_tls.as_ref().unwrap();
    assert!(terminal.captured);
    let frozen = terminal.bytes[..terminal.len].to_vec();
    assert_ne!(frozen, [] as [u8; 0]);
    for _ in 0..128 {
        let mut byte = [0; 1];
        let mut output = ReadBuf::new(&mut byte);
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut context, &mut output), Poll::Ready(Ok(()))));
        assert_eq!(output.filled(), b"x");
        assert_eq!(stream.state.write_framing, WriteFraming::TerminalTlsDrain);
        let terminal = stream.state.terminal_tls.as_ref().unwrap();
        assert_eq!(&terminal.bytes[..terminal.len], frozen);
        assert_eq!(terminal.offset, 0);
        assert_eq!(stream.io.output, [] as [u8; 0]);
        assert!(!stream.state.connection.as_rustls().unwrap().wants_write(), "peer KU stays in one deferred slot");
        assert!(!control.snapshot().write_committed);
    }
    assert!(stream.io.reads > 0 && stream.io.write_pending > 0);
    stream.io.write_allowed = true;
    stream.io.flush_allowed = false;
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    assert_eq!(stream.io.output, frozen);
    assert!(stream.io.flush_pending > 0);
    assert!(!control.snapshot().write_committed);
    assert!(Pin::new(&mut stream).poll_write(&mut context, b"raw-tail").is_pending());
    stream.io.flush_allowed = true;
    assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, b"raw-tail"), Poll::Ready(Ok(8))));
    assert_eq!(stream.state.write_framing, WriteFraming::Direct);
    let mut exact = frozen;
    exact.extend_from_slice(b"raw-tail");
    assert_eq!(stream.io.output, exact, "no newly generated TLS control follows terminal frame");
    assert_eq!(control.snapshot().raw_write_accepted_bytes, 8);
}

#[test]
fn terminal_pending_real_empty_control_read_is_bounded_and_self_wakes() {
    let (client, mut peer) = super::direct_tests::established_tls_pair();
    let mut incoming = Vec::new();
    // Fewer than rustls' consecutive KU rejection threshold. Each KU is one
    // real encrypted record requiring header + body boundary reads.
    for _ in 0..12 {
        peer.refresh_traffic_keys().unwrap();
        while peer.wants_write() { peer.write_tls(&mut incoming).unwrap(); }
    }
    peer.writer().write_all(b"after-controls").unwrap();
    while peer.wants_write() { peer.write_tls(&mut incoming).unwrap(); }
    let mut stream = RustlsAsyncStream::new(ControlledIo::new(incoming), client);
    let control = RealityDirectControl::default();
    stream.state.direct_control = Some(control.clone());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut context = Context::from_waker(&waker);
    let frame = direct_frame();
    assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &frame), Poll::Ready(Ok(count)) if count == frame.len()));
    control.request_write();
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    let mut bytes = [0; 32];
    let before_reads = stream.io.reads;
    let before_wakes = wakes.0.load(Ordering::Relaxed);
    let mut output = ReadBuf::new(&mut bytes);
    assert!(Pin::new(&mut stream).poll_read(&mut context, &mut output).is_pending());
    assert_eq!(output.filled(), [] as [u8; 0]);
    assert_eq!(stream.io.reads - before_reads, ADAPTER_POLL_OPERATIONS);
    assert!(wakes.0.load(Ordering::Relaxed) > before_wakes, "quota Pending owns a real self-wake");
    let mut successful = false;
    for _ in 0..4 {
        let mut output = ReadBuf::new(&mut bytes);
        match Pin::new(&mut stream).poll_read(&mut context, &mut output) {
            Poll::Ready(Ok(())) => {
                assert_eq!(output.filled(), b"after-controls");
                successful = true;
                break;
            }
            Poll::Pending => assert_eq!(output.filled(), [] as [u8; 0]),
            Poll::Ready(Err(error)) => panic!("real TLS control failed: {error}"),
        }
    }
    assert!(successful);
    assert_eq!(stream.io.output, [] as [u8; 0]);
    assert!(!control.snapshot().write_committed);
}

#[test]
fn terminal_fifo_checked_capacity_identifies_overflow_without_partial_copy() {
    let mut terminal = TerminalTlsDrain::new();
    let exact = vec![7; TERMINAL_TLS_CAPACITY];
    assert_eq!(BoundedTerminalSink(&mut terminal).write(&exact).unwrap(), TERMINAL_TLS_CAPACITY);
    let error = BoundedTerminalSink(&mut terminal).write(b"overflow").unwrap_err();
    assert!(error.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<TerminalTlsOverflow>));
    assert_eq!(terminal.len, TERMINAL_TLS_CAPACITY);
    assert_eq!(&*terminal.bytes, exact);
    let mut terminal = TerminalTlsDrain::new();
    let too_large = vec![7; TERMINAL_TLS_CAPACITY + 1];
    let error = BoundedTerminalSink(&mut terminal).write_vectored(&[io::IoSlice::new(&too_large)]).unwrap_err();
    assert!(error.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<TerminalTlsOverflow>));
    assert_eq!(terminal.len, 0);
}

#[test]
fn successful_plaintext_count_survives_quota_and_partial_terminal_drain() {
    let (client, mut peer) = super::direct_tests::established_tls_pair();
    let mut io = ControlledIo::new(Vec::new());
    io.write_allowed = true;
    io.write_limit = 1;
    let mut stream = RustlsAsyncStream::new(io, client);
    let control = RealityDirectControl::default();
    stream.state.direct_control = Some(control.clone());
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut context = Context::from_waker(&waker);
    let frame = direct_frame();
    assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &frame), Poll::Ready(Ok(count)) if count == frame.len()));
    assert_eq!(stream.io.output.len(), ADAPTER_POLL_OPERATIONS);
    assert!(wakes.0.load(Ordering::Relaxed) > 0);
    control.request_write();
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    let terminal = stream.state.terminal_tls.as_ref().unwrap();
    assert!(terminal.offset > 0 && terminal.offset < terminal.len);
    let committed_prefix = stream.io.output.clone();
    for _ in 0..8 {
        if matches!(Pin::new(&mut stream).poll_flush(&mut context), Poll::Ready(Ok(()))) {
            break;
        }
    }
    assert_eq!(stream.state.write_framing, WriteFraming::Direct);
    assert!(stream.io.output.starts_with(&committed_prefix));
    assert!(control.snapshot().write_committed);
    let mut wire = Cursor::new(&stream.io.output);
    peer.read_tls(&mut wire).unwrap();
    peer.process_new_packets().unwrap();
    let mut plaintext = vec![0; frame.len()];
    peer.reader().read_exact(&mut plaintext).unwrap();
    assert_eq!(plaintext, frame, "partial drains neither skip nor replay accepted plaintext");
    assert_eq!(wire.position(), stream.io.output.len() as u64);
}

#[test]
fn real_tls_error_during_terminal_pending_remains_error_without_socket_alert() {
    let (client, mut peer) = super::direct_tests::established_tls_pair();
    peer.writer().write_all(b"corrupt").unwrap();
    let mut incoming = Vec::new();
    while peer.wants_write() { peer.write_tls(&mut incoming).unwrap(); }
    *incoming.last_mut().unwrap() ^= 1;
    let mut stream = RustlsAsyncStream::new(ControlledIo::new(incoming), client);
    let control = RealityDirectControl::default();
    stream.state.direct_control = Some(control.clone());
    let mut context = Context::from_waker(Waker::noop());
    let frame = direct_frame();
    assert!(matches!(Pin::new(&mut stream).poll_write(&mut context, &frame), Poll::Ready(Ok(count)) if count == frame.len()));
    control.request_write();
    assert!(Pin::new(&mut stream).poll_flush(&mut context).is_pending());
    let frozen_len = stream.state.terminal_tls.as_ref().unwrap().len;
    let mut content = [0; 32];
    let mut output = ReadBuf::new(&mut content);
    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_read(&mut context, &mut output) else {
        panic!("authenticated TLS corruption must remain a real error");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>));
    assert_eq!(stream.io.output, [] as [u8; 0]);
    assert_eq!(stream.state.terminal_tls.as_ref().unwrap().len, frozen_len);
    assert!(!control.snapshot().write_committed);
    assert_eq!(control.snapshot().raw_write_accepted_bytes, 0);
}
