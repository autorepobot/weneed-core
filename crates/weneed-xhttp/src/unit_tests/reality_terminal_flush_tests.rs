// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic adapter control with real TLS1.3 and duplex(64).
//! Registered under `reality_async` for root's serial pre-fix/candidate run.
//! This isolates the transport barrier; it is not an authenticated Core proof.

use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};

use rustls::{ClientConnection, ServerConnection};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use weneed_vision_core::{
    DecoderEffect, EncoderEffect, FrameEncoder, VisionCommand, VisionFrameDecoder,
};

use super::{RealityDirectControl, RustlsAsyncStream, RustlsTlsConnection, WriteFraming};

const USER_ID: [u8; 16] = *b"terminal-flush02";
const TRANSPORT_CAPACITY: usize = 64;
const FRAME_BODY_BYTES: usize = 1024;
const MAX_ROUNDS: usize = 128;
const LEFT_RAW: &[u8] = b"left-raw";
const RIGHT_RAW: &[u8] = b"right-raw";

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// All Pending/Ready/wakes originate in the real duplex, never this wrapper.
struct ObservedDuplex {
    inner: DuplexStream,
    read_polls: usize,
    read_bytes: usize,
    write_pending: usize,
    accepted_wire: Vec<u8>,
}

impl ObservedDuplex {
    fn new(inner: DuplexStream) -> Self {
        Self {
            inner,
            read_polls: 0,
            read_bytes: 0,
            write_pending: 0,
            accepted_wire: Vec::new(),
        }
    }
}

impl AsyncRead for ObservedDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_polls += 1;
        let initial_len = output.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, output);
        if matches!(&result, Poll::Ready(Ok(()))) {
            self.read_bytes += output.filled().len() - initial_len;
        }
        result
    }
}

impl AsyncWrite for ObservedDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, input);
        match &result {
            Poll::Pending => self.write_pending += 1,
            Poll::Ready(Ok(count)) => self.accepted_wire.extend_from_slice(&input[..*count]),
            Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

struct Endpoint<C> {
    stream: RustlsAsyncStream<C, ObservedDuplex>,
    control: RealityDirectControl,
    decoder: VisionFrameDecoder,
    frame_content: Vec<u8>,
    raw_content: Vec<u8>,
    old_frame_received: bool,
}

impl<C: RustlsTlsConnection + Unpin> Endpoint<C> {
    fn new(connection: C, io: DuplexStream) -> Self {
        let control = RealityDirectControl::default();
        let mut stream = RustlsAsyncStream::new(ObservedDuplex::new(io), connection);
        // Test-only explicit grant. Production requires authenticated proof.
        stream.state.direct_control = Some(control.clone());
        Self {
            stream,
            control,
            decoder: VisionFrameDecoder::new(USER_ID),
            frame_content: Vec::new(),
            raw_content: Vec::new(),
            old_frame_received: false,
        }
    }

    fn receive_once(&mut self, context: &mut Context<'_>) {
        let mut storage = [0_u8; 256];
        let mut output = ReadBuf::new(&mut storage);
        match Pin::new(&mut self.stream).poll_read(context, &mut output) {
            Poll::Pending => {}
            Poll::Ready(Err(error)) => panic!("real TLS/IO read failed: {error}"),
            Poll::Ready(Ok(())) => {
                assert!(!output.filled().is_empty(), "unexpected early EOF");
                if self.old_frame_received {
                    self.raw_content.extend_from_slice(output.filled());
                } else {
                    let decoded = self.decoder.push(output.filled()).unwrap();
                    self.frame_content.extend_from_slice(&decoded.content);
                    if decoded.effect == Some(DecoderEffect::SwitchToRawAfterDelivery) {
                        assert_eq!(self.frame_content.len(), FRAME_BODY_BYTES);
                        // All final-frame content was delivered before this request.
                        self.old_frame_received = true;
                        self.control.request_read();
                    }
                }
            }
        }
    }

    fn flush_once(&mut self, context: &mut Context<'_>) {
        if let Poll::Ready(Err(error)) = Pin::new(&mut self.stream).poll_flush(context) {
            panic!("real TLS/IO flush failed: {error}");
        }
    }

    fn write_is_raw(&self) -> bool {
        matches!(self.stream.state.write_framing, WriteFraming::Direct)
    }

    fn submit_final_direct_frame(&mut self, byte: u8, context: &mut Context<'_>) {
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder
            .prepare(&vec![byte; FRAME_BODY_BYTES], 0, VisionCommand::Direct)
            .unwrap();
        let accepted = match Pin::new(&mut self.stream).poll_write(context, frame.bytes()) {
            Poll::Ready(Ok(accepted)) => accepted,
            other => panic!("small final frame should be accepted by bounded rustls: {other:?}"),
        };
        assert_eq!(accepted, frame.bytes().len());
        assert_eq!(
            encoder.complete_write(frame.operation()).unwrap(),
            EncoderEffect::SwitchToRawAfterWrite
        );
        self.control.request_write();
        assert!(Pin::new(&mut self.stream).poll_flush(context).is_pending());
        assert!(self.stream.io.write_pending > 0);
        assert_eq!(self.stream.io.accepted_wire.len(), TRANSPORT_CAPACITY);
        assert!(
            !self.write_is_raw(),
            "flush Pending cannot commit raw writes"
        );
    }
}

fn assert_tls_then_raw(wire: &[u8], raw: &[u8]) {
    assert!(wire.ends_with(raw));
    let old_len = wire.len() - raw.len();
    let mut offset = 0;
    let mut records = 0;
    while offset < old_len {
        assert!(offset + 5 <= old_len);
        assert_eq!(&wire[offset..offset + 3], &[23, 3, 3]);
        let body_len = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        offset += 5 + body_len;
        records += 1;
    }
    assert_eq!(offset, old_len, "old record ends at the first raw byte");
    assert_eq!(
        records, 1,
        "no automatic TLS record may follow the Direct frame"
    );
}

/// Same contract before and after the repair: old code must emit a retained
/// FAIL because both `poll_read` paths stop before touching ready duplex input.
#[test]
#[allow(clippy::too_many_lines, reason = "The paired real-TLS setup and physical backpressure receipts remain in one deterministic witness")]
#[allow(clippy::similar_names, reason = "Each direction's wake counter and its associated waker are distinct test facts")]
fn dir02_terminal_direct_flush_progresses_under_two_sided_backpressure() {
    let (client_connection, server_connection): (ClientConnection, ServerConnection) =
        super::direct_tests::established_tls_pair();
    let (left_io, right_io) = tokio::io::duplex(TRANSPORT_CAPACITY);
    let mut left = Endpoint::new(client_connection, left_io);
    let mut right = Endpoint::new(server_connection, right_io);
    let left_wakes = Arc::new(WakeCount::default());
    let right_wakes = Arc::new(WakeCount::default());
    let left_waker = Waker::from(Arc::clone(&left_wakes));
    let right_waker = Waker::from(Arc::clone(&right_wakes));
    let mut left_context = Context::from_waker(&left_waker);
    let mut right_context = Context::from_waker(&right_waker);

    left.submit_final_direct_frame(0x31, &mut left_context);
    right.submit_final_direct_frame(0x72, &mut right_context);
    assert_eq!(left.stream.io.read_polls, 0);
    assert_eq!(right.stream.io.read_polls, 0);
    let left_wakes_before = left_wakes.0.load(Ordering::Relaxed);
    let right_wakes_before = right_wakes.0.load(Ordering::Relaxed);

    // Both pending writes are registered first. Only the production read
    // paths can consume the opposite buffers and release their real capacity.
    left.receive_once(&mut left_context);
    right.receive_once(&mut right_context);
    let reads_reached_transport = left.stream.io.read_bytes > 0 && right.stream.io.read_bytes > 0;
    eprintln!(
        "DIR02_INITIAL {}",
        json!({
            "real_tls": "TLS1.3", "duplex_capacity": TRANSPORT_CAPACITY,
            "left_write_pending": left.stream.io.write_pending,
            "right_write_pending": right.stream.io.write_pending,
            "left_read_polls": left.stream.io.read_polls,
            "right_read_polls": right.stream.io.read_polls,
            "left_read_bytes": left.stream.io.read_bytes,
            "right_read_bytes": right.stream.io.read_bytes,
            "left_actual_wakes": left_wakes.0.load(Ordering::Relaxed) - left_wakes_before,
            "right_actual_wakes": right_wakes.0.load(Ordering::Relaxed) - right_wakes_before,
            "status": if reads_reached_transport { "PROGRESS" } else { "FAIL" },
        })
    );
    assert!(
        reads_reached_transport,
        "DIR-02: terminal flush blocks both ready reverse read paths"
    );
    assert!(left_wakes.0.load(Ordering::Relaxed) > left_wakes_before);
    assert!(right_wakes.0.load(Ordering::Relaxed) > right_wakes_before);

    for _ in 0..MAX_ROUNDS {
        left.flush_once(&mut left_context);
        right.flush_once(&mut right_context);
        if !left.old_frame_received {
            left.receive_once(&mut left_context);
        }
        if !right.old_frame_received {
            right.receive_once(&mut right_context);
        }
        if left.old_frame_received
            && right.old_frame_received
            && left.write_is_raw()
            && right.write_is_raw()
        {
            break;
        }
    }
    assert!(left.old_frame_received && right.old_frame_received);
    assert!(left.write_is_raw() && right.write_is_raw());
    assert_eq!(left.frame_content, vec![0x72; FRAME_BODY_BYTES]);
    assert_eq!(right.frame_content, vec![0x31; FRAME_BODY_BYTES]);
    assert!(
        matches!(Pin::new(&mut left.stream).poll_write(&mut left_context, LEFT_RAW), Poll::Ready(Ok(count)) if count == LEFT_RAW.len())
    );
    assert!(
        matches!(Pin::new(&mut right.stream).poll_write(&mut right_context, RIGHT_RAW), Poll::Ready(Ok(count)) if count == RIGHT_RAW.len())
    );
    left.receive_once(&mut left_context);
    right.receive_once(&mut right_context);
    assert_eq!(left.raw_content, RIGHT_RAW);
    assert_eq!(right.raw_content, LEFT_RAW);
    assert_tls_then_raw(&left.stream.io.accepted_wire, LEFT_RAW);
    assert_tls_then_raw(&right.stream.io.accepted_wire, RIGHT_RAW);
    assert!(matches!(
        Pin::new(&mut left.stream).poll_shutdown(&mut left_context),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut right.stream).poll_shutdown(&mut right_context),
        Poll::Ready(Ok(()))
    ));
    for (wire, raw) in [
        (&left.stream.io.accepted_wire, LEFT_RAW),
        (&right.stream.io.accepted_wire, RIGHT_RAW),
    ] {
        assert_tls_then_raw(wire, raw);
    }
    let mut left_storage = [0_u8; 1];
    let mut right_storage = [0_u8; 1];
    let mut left_eof = ReadBuf::new(&mut left_storage);
    let mut right_eof = ReadBuf::new(&mut right_storage);
    assert!(matches!(
        Pin::new(&mut left.stream).poll_read(&mut left_context, &mut left_eof),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut right.stream).poll_read(&mut right_context, &mut right_eof),
        Poll::Ready(Ok(()))
    ));
    assert!(left_eof.filled().is_empty() && right_eof.filled().is_empty());
    eprintln!(
        "DIR02_FINAL {}",
        json!({"status":"PASS", "left_old_content":left.frame_content.len(), "right_old_content":right.frame_content.len(), "left_raw":left.raw_content.len(), "right_raw":right.raw_content.len(), "left_eof":true, "right_eof":true})
    );
}
