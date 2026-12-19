// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic `HTTP/2` receive-window comparison benchmark over an in-memory
//! bandwidth-delay-product (`BDP`) full-duplex virtual link with an in-line
//! `RFC 9113` binary wire frame tap and live buffer accounting.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant as TokioInstant, Sleep, sleep_until};
use weneed_xhttp::xhttp_h2_connection::{
    DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE, DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE,
    configure_default_server_receive_windows,
};

const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_HEADER_LEN: usize = 9;
const H2_FRAME_TYPE_DATA: u8 = 0x00;
const H2_FRAME_TYPE_WINDOW_UPDATE: u8 = 0x08;
const H2_DATA_FLAG_PADDED: u8 = 0x08;

const RFC_DEFAULT_WINDOW_BYTES: u32 = 65_535;
const ALIGNED_CLIENT_STREAM_WINDOW_BYTES: u32 = 2 * 1024 * 1024;
const ALIGNED_SERVER_STREAM_WINDOW_BYTES: u32 = DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE;
const ALIGNED_CONNECTION_WINDOW_BYTES: u32 = DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE;
const _: () = assert!(ALIGNED_SERVER_STREAM_WINDOW_BYTES == 1024 * 1024);
const _: () = assert!(ALIGNED_CONNECTION_WINDOW_BYTES == 4 * 1024 * 1024);

const BENCHMARK_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const BENCHMARK_ONE_WAY_DELAY: Duration = Duration::from_millis(50);
const LINK_PIPE_CAPACITY_BYTES: usize = 8 * 1024 * 1024;
const STREAM_WRITE_CHUNK_BYTES: usize = 16 * 1024;

/// Lock-free tracker for total live buffered bytes across virtual link pipes
/// and active `HTTP/2` receive buffers.
#[derive(Debug, Default)]
struct LiveBufferTracker {
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
}

impl LiveBufferTracker {
    fn new() -> Self {
        Self::default()
    }

    fn acquire(self: &Arc<Self>, bytes: usize) -> BufferLease {
        if bytes > 0 {
            let previous = self.live_bytes.fetch_add(bytes, Ordering::AcqRel);
            let current = previous
                .checked_add(bytes)
                .expect("live buffer byte counter overflowed usize");
            self.peak_bytes.fetch_max(current, Ordering::AcqRel);
        }
        BufferLease {
            tracker: Arc::clone(self),
            held_bytes: bytes,
        }
    }

    fn release_raw(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let previous = self.live_bytes.fetch_sub(bytes, Ordering::AcqRel);
        assert!(
            previous >= bytes,
            "live buffer byte counter underflow: releasing {bytes} bytes with only {previous} live"
        );
    }

    fn release_in_drop(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut current = self.live_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(bytes);
            match self.live_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    fn live_bytes(&self) -> usize {
        self.live_bytes.load(Ordering::Acquire)
    }

    fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Acquire)
    }
}

/// Shared pool tracking `DATA` payload bytes that have entered an endpoint's
/// `HTTP/2` receive queue on `poll_read` and have not yet been consumed and
/// released by the application.
#[derive(Debug)]
struct EndpointReceivePool {
    tracker: Arc<LiveBufferTracker>,
    held_bytes: AtomicUsize,
}

impl EndpointReceivePool {
    fn new(tracker: Arc<LiveBufferTracker>) -> Self {
        Self {
            tracker,
            held_bytes: AtomicUsize::new(0),
        }
    }

    fn accept_transferred(&self, bytes: usize) {
        if bytes > 0 {
            self.held_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    fn consume_and_release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let previous = self.held_bytes.fetch_sub(bytes, Ordering::AcqRel);
        assert!(
            previous >= bytes,
            "receive pool underflow: consuming {bytes} bytes with only {previous} buffered"
        );
        self.tracker.release_raw(bytes);
    }

    fn held_bytes(&self) -> usize {
        self.held_bytes.load(Ordering::Acquire)
    }
}

impl Drop for EndpointReceivePool {
    fn drop(&mut self) {
        let leaked = self.held_bytes.swap(0, Ordering::AcqRel);
        if leaked > 0 {
            self.tracker.release_in_drop(leaked);
        }
    }
}

/// RAII lease representing bytes queued inside one in-flight virtual link chunk.
#[derive(Debug)]
struct BufferLease {
    tracker: Arc<LiveBufferTracker>,
    held_bytes: usize,
}

impl BufferLease {
    fn transfer_to_receive_pool(&mut self, pool: &EndpointReceivePool, bytes: usize) {
        assert!(
            self.held_bytes >= bytes,
            "cannot transfer {bytes} bytes from lease holding {}",
            self.held_bytes
        );
        self.held_bytes -= bytes;
        pool.accept_transferred(bytes);
    }

    fn release(&mut self, bytes: usize) {
        assert!(
            self.held_bytes >= bytes,
            "cannot release {bytes} bytes from lease holding {}",
            self.held_bytes
        );
        self.held_bytes -= bytes;
        self.tracker.release_raw(bytes);
    }
}

impl Drop for BufferLease {
    fn drop(&mut self) {
        if self.held_bytes > 0 {
            let remaining = self.held_bytes;
            self.held_bytes = 0;
            self.tracker.release_in_drop(remaining);
        }
    }
}

/// Exact `WINDOW_UPDATE` and `DATA` counters observed by an `RFC 9113` wire tap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct WireFrameSnapshot {
    stream_window_updates: usize,
    connection_window_updates: usize,
    data_frames: usize,
    data_payload_bytes: usize,
    clean_frame_boundary: bool,
}

impl WireFrameSnapshot {
    fn total_window_updates(self) -> usize {
        self.stream_window_updates + self.connection_window_updates
    }
}

/// Streaming `RFC 9113` binary frame parser tapping raw wire bytes across
/// arbitrary chunk boundaries without mutating or re-buffering wire traffic.
#[derive(Debug)]
struct H2WireFrameTap {
    preface_buf: [u8; 24],
    preface_filled: usize,
    expect_client_preface: bool,
    header_buf: [u8; H2_FRAME_HEADER_LEN],
    header_filled: usize,
    current_frame_type: u8,
    payload_remaining: usize,
    stream_window_updates: usize,
    connection_window_updates: usize,
    data_frames: usize,
    data_payload_bytes: usize,
}

impl H2WireFrameTap {
    fn new(expect_client_preface: bool) -> Self {
        Self {
            preface_buf: [0_u8; 24],
            preface_filled: if expect_client_preface { 0 } else { 24 },
            expect_client_preface,
            header_buf: [0_u8; H2_FRAME_HEADER_LEN],
            header_filled: 0,
            current_frame_type: 0,
            payload_remaining: 0,
            stream_window_updates: 0,
            connection_window_updates: 0,
            data_frames: 0,
            data_payload_bytes: 0,
        }
    }

    /// Parses `bytes` in streaming order and returns how many `DATA` frame
    /// payload bytes were contained within `bytes`.
    fn observe_wire_bytes(&mut self, mut bytes: &[u8]) -> usize {
        let mut slice_data_payload_bytes = 0_usize;

        if self.preface_filled < H2_CLIENT_PREFACE.len() {
            let needed = H2_CLIENT_PREFACE.len() - self.preface_filled;
            let take = needed.min(bytes.len());
            self.preface_buf[self.preface_filled..self.preface_filled + take]
                .copy_from_slice(&bytes[..take]);
            self.preface_filled += take;
            bytes = &bytes[take..];
            if self.preface_filled == H2_CLIENT_PREFACE.len() && self.expect_client_preface {
                assert_eq!(
                    &self.preface_buf, H2_CLIENT_PREFACE,
                    "client direction must start with RFC 9113 24-byte connection preface"
                );
            }
        }

        while !bytes.is_empty() {
            if self.payload_remaining > 0 {
                let take = self.payload_remaining.min(bytes.len());
                self.payload_remaining -= take;
                if self.current_frame_type == H2_FRAME_TYPE_DATA {
                    self.data_payload_bytes += take;
                    slice_data_payload_bytes += take;
                }
                bytes = &bytes[take..];
                continue;
            }

            let needed = H2_FRAME_HEADER_LEN - self.header_filled;
            let take = needed.min(bytes.len());
            self.header_buf[self.header_filled..self.header_filled + take]
                .copy_from_slice(&bytes[..take]);
            self.header_filled += take;
            bytes = &bytes[take..];

            if self.header_filled < H2_FRAME_HEADER_LEN {
                break;
            }

            self.header_filled = 0;
            let payload_len_u32 = u32::from_be_bytes([
                0,
                self.header_buf[0],
                self.header_buf[1],
                self.header_buf[2],
            ]);
            let payload_len = usize::try_from(payload_len_u32)
                .expect("24-bit HTTP/2 frame payload length fits in usize");
            let frame_type = self.header_buf[3];
            let flags = self.header_buf[4];
            let stream_id = u32::from_be_bytes([
                self.header_buf[5],
                self.header_buf[6],
                self.header_buf[7],
                self.header_buf[8],
            ]) & 0x7fff_ffff;

            if frame_type == H2_FRAME_TYPE_WINDOW_UPDATE {
                assert_eq!(
                    payload_len, 4,
                    "RFC 9113 WINDOW_UPDATE frame payload must be 4 octets"
                );
                if stream_id == 0 {
                    self.connection_window_updates += 1;
                } else {
                    self.stream_window_updates += 1;
                }
            } else if frame_type == H2_FRAME_TYPE_DATA {
                assert_eq!(
                    flags & H2_DATA_FLAG_PADDED,
                    0,
                    "unexpected PADDED DATA frame in benchmark stream"
                );
                self.data_frames += 1;
            }

            self.current_frame_type = frame_type;
            self.payload_remaining = payload_len;
        }

        slice_data_payload_bytes
    }

    fn snapshot(&self) -> WireFrameSnapshot {
        let preface_complete = self.preface_filled == H2_CLIENT_PREFACE.len();
        WireFrameSnapshot {
            stream_window_updates: self.stream_window_updates,
            connection_window_updates: self.connection_window_updates,
            data_frames: self.data_frames,
            data_payload_bytes: self.data_payload_bytes,
            clean_frame_boundary: preface_complete
                && self.header_filled == 0
                && self.payload_remaining == 0,
        }
    }
}

#[derive(Debug)]
struct InFlightChunk {
    bytes: Vec<u8>,
    offset: usize,
    delivery_at: TokioInstant,
    lease: BufferLease,
}

impl InFlightChunk {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
}

#[derive(Debug)]
struct SimplexPipeState {
    queue: VecDeque<InFlightChunk>,
    queued_bytes: usize,
    last_delivery_at: Option<TokioInstant>,
    eof: bool,
    reader_dropped: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    wire_tap: H2WireFrameTap,
    delivered_data_payload_bytes: usize,
    late_writes_discarded_after_reader_drop: usize,
}

/// Delivery-side counters used to prove that no `DATA` payload was lost on a pipe.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PipeDeliverySnapshot {
    queued_bytes: usize,
    delivered_data_payload_bytes: usize,
    late_writes_discarded_after_reader_drop: usize,
}

/// Result of one attempt to move bytes from the head of a pipe into a read buffer.
enum HeadDelivery {
    Delivered,
    EndOfStream,
    Empty,
    NotYetMatured(TokioInstant),
}

/// One direction of a virtual `BDP` link: non-blocking writes up to
/// `capacity_bytes` with fixed `one_way_delay` propagation latency per chunk
/// and strict `FIFO` delivery on `poll_read`.
#[derive(Debug)]
struct SimplexPipe {
    one_way_delay: Duration,
    capacity_bytes: usize,
    tracker: Arc<LiveBufferTracker>,
    state: Mutex<SimplexPipeState>,
}

impl SimplexPipe {
    fn new(
        one_way_delay: Duration,
        capacity_bytes: usize,
        expect_client_preface: bool,
        tracker: Arc<LiveBufferTracker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            one_way_delay,
            capacity_bytes,
            tracker,
            state: Mutex::new(SimplexPipeState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                last_delivery_at: None,
                eof: false,
                reader_dropped: false,
                read_waker: None,
                write_waker: None,
                wire_tap: H2WireFrameTap::new(expect_client_preface),
                delivered_data_payload_bytes: 0,
                late_writes_discarded_after_reader_drop: 0,
            }),
        })
    }

    fn enqueue_slices(
        &self,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut total_requested = 0_usize;
        for slice in slices {
            total_requested += slice.len();
        }
        if total_requested == 0 {
            return Poll::Ready(Ok(0));
        }

        let mut guard = self
            .state
            .lock()
            .expect("virtual BDP pipe mutex should not be poisoned");
        if guard.eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write after local shutdown of virtual BDP pipe",
            )));
        }
        if guard.reader_dropped {
            // The receiving endpoint is gone: a late control frame (for example a
            // GOAWAY answer) is still parsed by the wire tap, then dropped on the
            // floor. DATA integrity is checked separately against delivered bytes.
            for slice in slices {
                guard.wire_tap.observe_wire_bytes(slice);
            }
            guard.late_writes_discarded_after_reader_drop += total_requested;
            return Poll::Ready(Ok(total_requested));
        }

        let available = self.capacity_bytes.saturating_sub(guard.queued_bytes);
        if available == 0 {
            guard.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }

        let to_copy = total_requested.min(available);
        let mut payload = Vec::with_capacity(to_copy);
        let mut remaining = to_copy;
        for slice in slices {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(slice.len());
            if take > 0 {
                payload.extend_from_slice(&slice[..take]);
                remaining -= take;
            }
        }

        guard.wire_tap.observe_wire_bytes(&payload);
        let lease = self.tracker.acquire(payload.len());
        let candidate_delivery = TokioInstant::now() + self.one_way_delay;
        let delivery_at = guard
            .last_delivery_at
            .map_or(candidate_delivery, |prev| candidate_delivery.max(prev));
        guard.last_delivery_at = Some(delivery_at);
        guard.queued_bytes += payload.len();
        guard.queue.push_back(InFlightChunk {
            bytes: payload,
            offset: 0,
            delivery_at,
            lease,
        });
        let waker = guard.read_waker.take();
        drop(guard);
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(to_copy))
    }

    fn close_write(&self) {
        let waker = {
            let mut guard = match self.state.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.eof = true;
            guard.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn mark_reader_dropped(&self) {
        let (waker, discarded_chunks) = {
            let mut guard = match self.state.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.reader_dropped = true;
            let pending = guard.queued_bytes;
            guard.late_writes_discarded_after_reader_drop += pending;
            guard.queued_bytes = 0;
            let chunks: Vec<InFlightChunk> = guard.queue.drain(..).collect();
            (guard.write_waker.take(), chunks)
        };
        // Dropping the undeliverable chunks outside the lock releases their buffer leases.
        drop(discarded_chunks);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn delivery_snapshot(&self) -> PipeDeliverySnapshot {
        let guard = self
            .state
            .lock()
            .expect("virtual BDP pipe mutex should not be poisoned");
        PipeDeliverySnapshot {
            queued_bytes: guard.queued_bytes,
            delivered_data_payload_bytes: guard.delivered_data_payload_bytes,
            late_writes_discarded_after_reader_drop: guard.late_writes_discarded_after_reader_drop,
        }
    }

    fn wire_snapshot(&self) -> WireFrameSnapshot {
        self.state
            .lock()
            .expect("virtual BDP pipe mutex should not be poisoned")
            .wire_tap
            .snapshot()
    }
}

struct PipeReader {
    pipe: Arc<SimplexPipe>,
    read_timer: Option<Pin<Box<Sleep>>>,
    read_data_tap: H2WireFrameTap,
    receive_pool: Arc<EndpointReceivePool>,
}

impl PipeReader {
    fn new(
        pipe: Arc<SimplexPipe>,
        expect_client_preface: bool,
        receive_pool: Arc<EndpointReceivePool>,
    ) -> Self {
        Self {
            pipe,
            read_timer: None,
            read_data_tap: H2WireFrameTap::new(expect_client_preface),
            receive_pool,
        }
    }

    /// Moves matured head bytes into `buf`. When the head is not yet mature and
    /// the queue is empty, the read waker is registered under the same lock that
    /// observed the state, so a concurrent enqueue cannot be missed.
    fn try_deliver_head(
        &mut self,
        cx: &Context<'_>,
        buf: &mut ReadBuf<'_>,
        head_timer_fired: bool,
    ) -> HeadDelivery {
        let now = TokioInstant::now();
        let mut guard = self
            .pipe
            .state
            .lock()
            .expect("virtual BDP pipe mutex should not be poisoned");

        let Some(front) = guard.queue.front_mut() else {
            if guard.eof {
                return HeadDelivery::EndOfStream;
            }
            guard.read_waker = Some(cx.waker().clone());
            return HeadDelivery::Empty;
        };

        if !head_timer_fired && now < front.delivery_at {
            return HeadDelivery::NotYetMatured(front.delivery_at);
        }

        let take = front.remaining().min(buf.remaining());
        let slice = &front.bytes[front.offset..front.offset + take];
        buf.put_slice(slice);
        let data_bytes = self.read_data_tap.observe_wire_bytes(slice);
        front
            .lease
            .transfer_to_receive_pool(&self.receive_pool, data_bytes);
        front.lease.release(take - data_bytes);
        front.offset += take;
        if front.remaining() == 0 {
            guard.queue.pop_front();
        }
        guard.queued_bytes -= take;
        guard.delivered_data_payload_bytes += data_bytes;
        let write_waker = guard.write_waker.take();
        drop(guard);

        if let Some(waker) = write_waker {
            waker.wake();
        }
        HeadDelivery::Delivered
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut head_timer_fired = false;
        loop {
            match self.try_deliver_head(cx, buf, head_timer_fired) {
                HeadDelivery::Delivered | HeadDelivery::EndOfStream => {
                    self.read_timer = None;
                    return Poll::Ready(Ok(()));
                }
                HeadDelivery::Empty => {
                    self.read_timer = None;
                    return Poll::Pending;
                }
                HeadDelivery::NotYetMatured(deadline) => {
                    // The FIFO head can only be removed by this reader, so the
                    // pinned timer alone is a sufficient wakeup source here.
                    let timer = self
                        .read_timer
                        .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
                    if timer.deadline() != deadline {
                        timer.as_mut().reset(deadline);
                    }
                    if timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.read_timer = None;
                    head_timer_fired = true;
                }
            }
        }
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        self.pipe.mark_reader_dropped();
    }
}

struct PipeWriter {
    pipe: Arc<SimplexPipe>,
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        self.pipe.close_write();
    }
}

/// Full-duplex `AsyncRead + AsyncWrite` endpoint backed by two independent
/// simplex `BDP` pipes (`client -> server` and `server -> client`).
struct VirtualBdpEndpoint {
    reader: PipeReader,
    writer: PipeWriter,
}

impl AsyncRead for VirtualBdpEndpoint {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reader.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for VirtualBdpEndpoint {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let slices = [IoSlice::new(buf)];
        self.writer.pipe.enqueue_slices(cx, &slices)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writer.pipe.enqueue_slices(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.pipe.close_write();
        Poll::Ready(Ok(()))
    }
}

struct VirtualBdpLinkHandle {
    client_to_server: Arc<SimplexPipe>,
    server_to_client: Arc<SimplexPipe>,
    client_receive_pool: Arc<EndpointReceivePool>,
    server_receive_pool: Arc<EndpointReceivePool>,
    buffer_tracker: Arc<LiveBufferTracker>,
}

fn create_virtual_bdp_link(
    one_way_delay: Duration,
    pipe_capacity_bytes: usize,
) -> (VirtualBdpEndpoint, VirtualBdpEndpoint, VirtualBdpLinkHandle) {
    let buffer_tracker = Arc::new(LiveBufferTracker::new());
    let client_receive_pool = Arc::new(EndpointReceivePool::new(Arc::clone(&buffer_tracker)));
    let server_receive_pool = Arc::new(EndpointReceivePool::new(Arc::clone(&buffer_tracker)));

    let client_to_server = SimplexPipe::new(
        one_way_delay,
        pipe_capacity_bytes,
        true,
        Arc::clone(&buffer_tracker),
    );
    let server_to_client = SimplexPipe::new(
        one_way_delay,
        pipe_capacity_bytes,
        false,
        Arc::clone(&buffer_tracker),
    );

    let client_endpoint = VirtualBdpEndpoint {
        reader: PipeReader::new(
            Arc::clone(&server_to_client),
            false,
            Arc::clone(&client_receive_pool),
        ),
        writer: PipeWriter {
            pipe: Arc::clone(&client_to_server),
        },
    };
    let server_endpoint = VirtualBdpEndpoint {
        reader: PipeReader::new(
            Arc::clone(&client_to_server),
            true,
            Arc::clone(&server_receive_pool),
        ),
        writer: PipeWriter {
            pipe: Arc::clone(&server_to_client),
        },
    };

    let handle = VirtualBdpLinkHandle {
        client_to_server,
        server_to_client,
        client_receive_pool,
        server_receive_pool,
        buffer_tracker,
    };
    (client_endpoint, server_endpoint, handle)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowProfile {
    BaselineRfcDefaults,
    AlignedReceiveWindows,
}

impl WindowProfile {
    fn label(self) -> &'static str {
        match self {
            Self::BaselineRfcDefaults => "Before: 65,535 B / 65,535 B",
            Self::AlignedReceiveWindows => "After: C 2M/4M <-> S 1M/4M",
        }
    }

    fn client_builder(self) -> h2::client::Builder {
        let mut builder = h2::client::Builder::new();
        match self {
            Self::BaselineRfcDefaults => {
                builder
                    .initial_window_size(RFC_DEFAULT_WINDOW_BYTES)
                    .initial_connection_window_size(RFC_DEFAULT_WINDOW_BYTES);
            }
            Self::AlignedReceiveWindows => {
                builder
                    .initial_window_size(ALIGNED_CLIENT_STREAM_WINDOW_BYTES)
                    .initial_connection_window_size(ALIGNED_CONNECTION_WINDOW_BYTES)
                    .enable_push(false)
                    .max_concurrent_streams(0);
            }
        }
        builder
    }

    fn server_builder(self) -> h2::server::Builder {
        let mut builder = h2::server::Builder::new();
        match self {
            Self::BaselineRfcDefaults => {
                builder
                    .initial_window_size(RFC_DEFAULT_WINDOW_BYTES)
                    .initial_connection_window_size(RFC_DEFAULT_WINDOW_BYTES);
            }
            Self::AlignedReceiveWindows => {
                configure_default_server_receive_windows(&mut builder);
            }
        }
        builder
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransferDirection {
    DownlinkServerToClient,
    UplinkClientToServer,
}

impl TransferDirection {
    fn label(self) -> &'static str {
        match self {
            Self::DownlinkServerToClient => "Downlink (4 MiB S -> C)",
            Self::UplinkClientToServer => "Uplink   (4 MiB C -> S)",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TransferMetrics {
    direction: TransferDirection,
    profile: WindowProfile,
    payload_bytes: usize,
    elapsed: Duration,
    throughput_mib_per_sec: f64,
    stream_window_updates: usize,
    connection_window_updates: usize,
    total_window_updates: usize,
    receiver_window_updates: usize,
    peak_buffered_bytes: usize,
    residual_buffered_bytes: usize,
}

fn payload_word_bytes(word_index: u64) -> [u8; 8] {
    word_index
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xD1B5_4A32_D192_ED03)
        .to_be_bytes()
}

fn generate_payload_chunk(start_offset: usize, len: usize) -> Bytes {
    let mut out = vec![0_u8; len];
    let mut pos = 0_usize;
    while pos < len {
        let global = start_offset + pos;
        let word_index = u64::try_from(global / 8).expect("byte offset fits in u64");
        let word = payload_word_bytes(word_index);
        let lane = global & 7;
        if lane == 0 && len - pos >= 8 {
            out[pos..pos + 8].copy_from_slice(&word);
            pos += 8;
        } else {
            out[pos] = word[lane];
            pos += 1;
        }
    }
    Bytes::from(out)
}

fn verify_payload_chunk(start_offset: usize, chunk: &[u8]) -> Result<(), String> {
    let mut pos = 0_usize;
    while pos < chunk.len() {
        let global = start_offset + pos;
        let word_index = u64::try_from(global / 8).expect("byte offset fits in u64");
        let word = payload_word_bytes(word_index);
        let lane = global & 7;
        if lane == 0 && chunk.len() - pos >= 8 {
            if chunk[pos..pos + 8] != word {
                return Err(format!(
                    "payload integrity mismatch at 8-byte aligned offset {global}"
                ));
            }
            pos += 8;
        } else {
            if chunk[pos] != word[lane] {
                return Err(format!(
                    "payload integrity mismatch at byte offset {global}: got {:#04x}, expected {:#04x}",
                    chunk[pos], word[lane]
                ));
            }
            pos += 1;
        }
    }
    Ok(())
}

async fn send_deterministic_payload(
    send_stream: &mut h2::SendStream<Bytes>,
    total_bytes: usize,
) -> Result<(), String> {
    send_stream.reserve_capacity(total_bytes);
    let mut sent_offset = 0_usize;
    while sent_offset < total_bytes {
        let available = if send_stream.capacity() > 0 {
            send_stream.capacity()
        } else {
            poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| "HTTP/2 send stream closed before payload completed".to_string())?
                .map_err(|err| format!("HTTP/2 poll_capacity failed: {err}"))?
        };
        let remaining = total_bytes - sent_offset;
        let chunk_len = available.min(remaining).min(STREAM_WRITE_CHUNK_BYTES);
        assert!(
            chunk_len > 0,
            "assigned HTTP/2 send capacity must be non-zero"
        );
        let chunk = generate_payload_chunk(sent_offset, chunk_len);
        sent_offset += chunk_len;
        let end_of_stream = sent_offset == total_bytes;
        send_stream
            .send_data(chunk, end_of_stream)
            .map_err(|err| format!("HTTP/2 send_data failed at offset {sent_offset}: {err}"))?;
    }
    Ok(())
}

async fn receive_and_verify_payload(
    recv_stream: &mut h2::RecvStream,
    expected_bytes: usize,
    receive_pool: &EndpointReceivePool,
) -> Result<usize, String> {
    let mut verified_offset = 0_usize;
    while let Some(chunk_res) = recv_stream.data().await {
        let chunk = chunk_res.map_err(|err| format!("HTTP/2 RecvStream error: {err}"))?;
        let chunk_len = chunk.len();
        verify_payload_chunk(verified_offset, &chunk)?;
        verified_offset += chunk_len;
        drop(chunk);
        receive_pool.consume_and_release(chunk_len);
        if chunk_len > 0 {
            recv_stream
                .flow_control()
                .release_capacity(chunk_len)
                .map_err(|err| format!("HTTP/2 release_capacity({chunk_len}) failed: {err}"))?;
        }
    }
    let trailers = recv_stream
        .trailers()
        .await
        .map_err(|err| format!("HTTP/2 trailers poll failed: {err}"))?;
    if trailers.is_some() {
        return Err("unexpected HTTP/2 trailers in benchmark stream".to_string());
    }
    if verified_offset != expected_bytes {
        return Err(format!(
            "payload length mismatch: received {verified_offset} bytes, expected {expected_bytes}"
        ));
    }
    Ok(verified_offset)
}

async fn handle_server_stream(
    direction: TransferDirection,
    payload_bytes: usize,
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    server_receive_pool: Arc<EndpointReceivePool>,
) -> Result<usize, String> {
    match direction {
        TransferDirection::DownlinkServerToClient => {
            if request.method() != Method::GET {
                return Err(format!(
                    "expected GET for downlink, got {}",
                    request.method()
                ));
            }
            let mut req_body = request.into_body();
            let empty = receive_and_verify_payload(&mut req_body, 0, &server_receive_pool).await?;
            assert_eq!(empty, 0, "downlink GET request body must be empty");

            let response = Response::builder()
                .status(StatusCode::OK)
                .body(())
                .map_err(|err| format!("failed to build 200 OK response: {err}"))?;
            let mut send_stream = respond
                .send_response(response, false)
                .map_err(|err| format!("server send_response failed: {err}"))?;
            send_deterministic_payload(&mut send_stream, payload_bytes).await?;
            Ok(payload_bytes)
        }
        TransferDirection::UplinkClientToServer => {
            if request.method() != Method::POST {
                return Err(format!(
                    "expected POST for uplink, got {}",
                    request.method()
                ));
            }
            let mut req_body = request.into_body();
            let received =
                receive_and_verify_payload(&mut req_body, payload_bytes, &server_receive_pool)
                    .await?;
            let response = Response::builder()
                .status(StatusCode::OK)
                .body(())
                .map_err(|err| format!("failed to build 200 OK response: {err}"))?;
            let _closed_stream = respond
                .send_response(response, true)
                .map_err(|err| format!("server send_response ACK failed: {err}"))?;
            Ok(received)
        }
    }
}

async fn drive_server_connection(
    direction: TransferDirection,
    profile: WindowProfile,
    payload_bytes: usize,
    server_io: VirtualBdpEndpoint,
    server_receive_pool: Arc<EndpointReceivePool>,
) -> Result<usize, String> {
    let server_builder = profile.server_builder();
    let mut server_conn = server_builder
        .handshake::<_, Bytes>(server_io)
        .await
        .map_err(|err| format!("server HTTP/2 handshake failed: {err}"))?;

    let accepted = server_conn
        .accept()
        .await
        .ok_or_else(|| "server HTTP/2 connection closed before accepting stream".to_string())?
        .map_err(|err| format!("server accept failed: {err}"))?;

    let mut handler_task = tokio::spawn(handle_server_stream(
        direction,
        payload_bytes,
        accepted.0,
        accepted.1,
        server_receive_pool,
    ));

    let transferred = tokio::select! {
        biased;
        join_res = &mut handler_task => {
            join_res.map_err(|err| format!("server stream handler task failed: {err}"))??
        }
        extra = server_conn.accept() => {
            match extra {
                Some(Ok(_)) => return Err("unexpected extra HTTP/2 stream on benchmark connection".to_string()),
                Some(Err(err)) => return Err(format!("server connection error during active stream: {err}")),
                None => return Err("server connection closed before stream handler completed".to_string()),
            }
        }
    };

    if let Some(next) = server_conn.accept().await {
        let _unexpected =
            next.map_err(|err| format!("server connection error during shutdown drain: {err}"))?;
        return Err("unexpected HTTP/2 stream arrived during shutdown drain".to_string());
    }
    Ok(transferred)
}

async fn drive_client_transfer(
    direction: TransferDirection,
    profile: WindowProfile,
    payload_bytes: usize,
    client_io: VirtualBdpEndpoint,
    client_receive_pool: Arc<EndpointReceivePool>,
) -> Result<(Duration, usize), String> {
    let client_builder = profile.client_builder();
    let (send_request, mut client_conn) = client_builder
        .handshake::<_, Bytes>(client_io)
        .await
        .map_err(|err| format!("client HTTP/2 handshake failed: {err}"))?;

    let mut ping_pong = client_conn
        .ping_pong()
        .ok_or_else(|| "HTTP/2 client connection missing PingPong handle".to_string())?;

    let client_driver = tokio::spawn(async move {
        client_conn
            .await
            .map_err(|err| format!("client HTTP/2 connection driver failed: {err}"))
    });

    // Complete initial SETTINGS and connection-window exchange before timing steady-state payload transfer.
    ping_pong
        .ping(h2::Ping::opaque())
        .await
        .map_err(|err| format!("warmup HTTP/2 PING failed: {err}"))?;
    drop(ping_pong);

    let mut send_request = send_request
        .ready()
        .await
        .map_err(|err| format!("client SendRequest readiness failed: {err}"))?;

    let transfer_started = Instant::now();
    let verified_bytes = match direction {
        TransferDirection::DownlinkServerToClient => {
            let request = Request::builder()
                .method(Method::GET)
                .uri("https://benchmark.example/downlink")
                .version(Version::HTTP_2)
                .body(())
                .map_err(|err| format!("failed to build GET request: {err}"))?;
            let (response_future, _send_stream) = send_request
                .send_request(request, true)
                .map_err(|err| format!("client GET send_request failed: {err}"))?;
            let response = response_future
                .await
                .map_err(|err| format!("client GET response failed: {err}"))?;
            if response.status() != StatusCode::OK {
                return Err(format!("unexpected GET status: {}", response.status()));
            }
            let mut recv_stream = response.into_body();
            receive_and_verify_payload(&mut recv_stream, payload_bytes, &client_receive_pool)
                .await?
        }
        TransferDirection::UplinkClientToServer => {
            let request = Request::builder()
                .method(Method::POST)
                .uri("https://benchmark.example/uplink")
                .version(Version::HTTP_2)
                .body(())
                .map_err(|err| format!("failed to build POST request: {err}"))?;
            let (response_future, mut send_stream) = send_request
                .send_request(request, false)
                .map_err(|err| format!("client POST send_request failed: {err}"))?;
            send_deterministic_payload(&mut send_stream, payload_bytes).await?;
            drop(send_stream);

            let response = response_future
                .await
                .map_err(|err| format!("client POST response failed: {err}"))?;
            if response.status() != StatusCode::OK {
                return Err(format!("unexpected POST status: {}", response.status()));
            }
            let mut ack_body = response.into_body();
            let empty = receive_and_verify_payload(&mut ack_body, 0, &client_receive_pool).await?;
            assert_eq!(empty, 0, "uplink 200 OK ACK response body must be empty");
            payload_bytes
        }
    };
    let elapsed = transfer_started.elapsed();

    // Drop the last SendRequest handle so the client emits GOAWAY(NO_ERROR) and closes cleanly.
    drop(send_request);
    client_driver
        .await
        .map_err(|err| format!("client connection task panicked: {err}"))??;
    Ok((elapsed, verified_bytes))
}

async fn run_transfer_case(
    direction: TransferDirection,
    profile: WindowProfile,
    payload_bytes: usize,
    one_way_delay: Duration,
) -> Result<TransferMetrics, String> {
    let (client_io, server_io, link) =
        create_virtual_bdp_link(one_way_delay, LINK_PIPE_CAPACITY_BYTES);

    let server_task = tokio::spawn(drive_server_connection(
        direction,
        profile,
        payload_bytes,
        server_io,
        Arc::clone(&link.server_receive_pool),
    ));

    let (elapsed, client_verified) = drive_client_transfer(
        direction,
        profile,
        payload_bytes,
        client_io,
        Arc::clone(&link.client_receive_pool),
    )
    .await?;

    let server_verified = server_task
        .await
        .map_err(|err| format!("server connection task panicked: {err}"))??;

    assert_eq!(client_verified, payload_bytes);
    assert_eq!(server_verified, payload_bytes);

    // Verify clean resource teardown before dropping link handles.
    let c2s_delivery = link.client_to_server.delivery_snapshot();
    let s2c_delivery = link.server_to_client.delivery_snapshot();
    assert_eq!(
        c2s_delivery.queued_bytes, 0,
        "client->server virtual link pipe retained unread bytes after shutdown"
    );
    assert_eq!(
        s2c_delivery.queued_bytes, 0,
        "server->client virtual link pipe retained unread bytes after shutdown"
    );
    assert_eq!(
        link.client_receive_pool.held_bytes(),
        0,
        "client receive pool retained unreleased DATA bytes after shutdown"
    );
    assert_eq!(
        link.server_receive_pool.held_bytes(),
        0,
        "server receive pool retained unreleased DATA bytes after shutdown"
    );

    let c2s_tap = link.client_to_server.wire_snapshot();
    let s2c_tap = link.server_to_client.wire_snapshot();
    assert!(
        c2s_tap.clean_frame_boundary,
        "client->server wire tap ended mid-frame"
    );
    assert!(
        s2c_tap.clean_frame_boundary,
        "server->client wire tap ended mid-frame"
    );

    match direction {
        TransferDirection::DownlinkServerToClient => {
            assert_eq!(s2c_tap.data_payload_bytes, payload_bytes);
            assert_eq!(c2s_tap.data_payload_bytes, 0);
        }
        TransferDirection::UplinkClientToServer => {
            assert_eq!(c2s_tap.data_payload_bytes, payload_bytes);
            assert_eq!(s2c_tap.data_payload_bytes, 0);
        }
    }
    // Every DATA payload byte written onto the wire must have been delivered to the peer;
    // only post-close control frames may be discarded after a reader is gone.
    assert_eq!(
        c2s_delivery.delivered_data_payload_bytes, c2s_tap.data_payload_bytes,
        "client->server DATA payload lost on the virtual link: {c2s_delivery:?}"
    );
    assert_eq!(
        s2c_delivery.delivered_data_payload_bytes, s2c_tap.data_payload_bytes,
        "server->client DATA payload lost on the virtual link: {s2c_delivery:?}"
    );

    let residual_buffered_bytes = link.buffer_tracker.live_bytes();
    let peak_buffered_bytes = link.buffer_tracker.peak_bytes();

    let payload_u32 = u32::try_from(payload_bytes).expect("benchmark payload fits in u32");
    let payload_mib = f64::from(payload_u32) / (1024.0 * 1024.0);
    let throughput_mib_per_sec = payload_mib / elapsed.as_secs_f64().max(1e-9);

    let stream_window_updates = c2s_tap.stream_window_updates + s2c_tap.stream_window_updates;
    let connection_window_updates =
        c2s_tap.connection_window_updates + s2c_tap.connection_window_updates;
    let total_window_updates = stream_window_updates + connection_window_updates;
    let receiver_window_updates = match direction {
        TransferDirection::DownlinkServerToClient => c2s_tap.total_window_updates(),
        TransferDirection::UplinkClientToServer => s2c_tap.total_window_updates(),
    };

    Ok(TransferMetrics {
        direction,
        profile,
        payload_bytes,
        elapsed,
        throughput_mib_per_sec,
        stream_window_updates,
        connection_window_updates,
        total_window_updates,
        receiver_window_updates,
        peak_buffered_bytes,
        residual_buffered_bytes,
    })
}

fn format_ratio(numerator: usize, denominator: usize) -> f64 {
    let num = u32::try_from(numerator).expect("count fits in u32");
    let den = u32::try_from(denominator.max(1)).expect("count fits in u32");
    f64::from(num) / f64::from(den)
}

/// Minimum number of `WINDOW_UPDATE` frames per flow-control level needed to
/// return `payload_bytes` of credit when each increment is capped by the
/// `65,535 B` baseline target window.
fn minimum_baseline_window_updates_per_level(payload_bytes: usize) -> usize {
    let window = usize::try_from(RFC_DEFAULT_WINDOW_BYTES).expect("65,535 fits in usize");
    payload_bytes.saturating_sub(window).div_ceil(window)
}

fn print_comparison_report(cases: &[TransferMetrics; 4]) {
    println!();
    println!(
        "=== High-RTT (100 ms RTT / 50 ms one-way, 4 MiB Payload) HTTP/2 Receive-Window Comparison ==="
    );
    println!(
        "+-------------------------+-----------------------------+------------+------------+-----------+-----------+-----------+-------------+-------------+"
    );
    println!(
        "| Direction               | Window Profile              | Elapsed ms | MiB/s      | Stream WU | Conn WU   | Total WU  | Peak Buffer | Residual B  |"
    );
    println!(
        "+-------------------------+-----------------------------+------------+------------+-----------+-----------+-----------+-------------+-------------+"
    );
    for metric in cases {
        let elapsed_ms = metric.elapsed.as_secs_f64() * 1_000.0;
        println!(
            "| {:<23} | {:<27} | {:>10.2} | {:>10.2} | {:>9} | {:>9} | {:>9} | {:>9} B | {:>9} B |",
            metric.direction.label(),
            metric.profile.label(),
            elapsed_ms,
            metric.throughput_mib_per_sec,
            metric.stream_window_updates,
            metric.connection_window_updates,
            metric.total_window_updates,
            metric.peak_buffered_bytes,
            metric.residual_buffered_bytes,
        );
    }
    println!(
        "+-------------------------+-----------------------------+------------+------------+-----------+-----------+-----------+-------------+-------------+"
    );

    let dl_before = &cases[0];
    let dl_after = &cases[1];
    let ul_before = &cases[2];
    let ul_after = &cases[3];

    let dl_speedup = dl_after.throughput_mib_per_sec / dl_before.throughput_mib_per_sec.max(1e-9);
    let dl_wu_reduction = format_ratio(
        dl_before.total_window_updates,
        dl_after.total_window_updates,
    );
    let ul_speedup = ul_after.throughput_mib_per_sec / ul_before.throughput_mib_per_sec.max(1e-9);
    let ul_wu_reduction = format_ratio(
        ul_before.total_window_updates,
        ul_after.total_window_updates,
    );

    println!(
        "Downlink Summary: {:.2}x throughput ({:.2} -> {:.2} MiB/s), {:.1}x fewer wire WINDOW_UPDATE frames ({} -> {}, receiver-emitted {} -> {})",
        dl_speedup,
        dl_before.throughput_mib_per_sec,
        dl_after.throughput_mib_per_sec,
        dl_wu_reduction,
        dl_before.total_window_updates,
        dl_after.total_window_updates,
        dl_before.receiver_window_updates,
        dl_after.receiver_window_updates,
    );
    println!(
        "Uplink Summary  : {:.2}x throughput ({:.2} -> {:.2} MiB/s), {:.1}x fewer wire WINDOW_UPDATE frames ({} -> {}, receiver-emitted {} -> {})",
        ul_speedup,
        ul_before.throughput_mib_per_sec,
        ul_after.throughput_mib_per_sec,
        ul_wu_reduction,
        ul_before.total_window_updates,
        ul_after.total_window_updates,
        ul_before.receiver_window_updates,
        ul_after.receiver_window_updates,
    );
    println!();
}

fn encode_raw_frame(frame_type: u8, flags: u8, raw_stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len_u32 = u32::try_from(payload.len()).expect("test payload length fits in u24");
    let len_be = len_u32.to_be_bytes();
    assert_eq!(len_be[0], 0, "HTTP/2 frame payload exceeds 24-bit limit");
    let sid_be = raw_stream_id.to_be_bytes();
    let mut frame = Vec::with_capacity(H2_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len_be[1..4]);
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&sid_be);
    frame.extend_from_slice(payload);
    frame
}

#[tokio::test(flavor = "current_thread")]
async fn virtual_bdp_link_and_wire_frame_tap_preserve_integrity_and_release_buffers() {
    // 1. Verify streaming RFC 9113 big-endian frame tap across 1-byte and odd-sized chunks,
    //    including client preface handling and reserved high-bit (0x8000_0000) stream ID masking.
    let mut raw_stream = Vec::new();
    raw_stream.extend_from_slice(H2_CLIENT_PREFACE);
    raw_stream.extend_from_slice(&encode_raw_frame(0x04, 0x00, 0, &[0, 4, 0, 16, 0, 0]));
    raw_stream.extend_from_slice(&encode_raw_frame(
        H2_FRAME_TYPE_WINDOW_UPDATE,
        0x00,
        0x8000_0000,
        &4_128_769_u32.to_be_bytes(),
    ));
    raw_stream.extend_from_slice(&encode_raw_frame(
        H2_FRAME_TYPE_WINDOW_UPDATE,
        0x00,
        0x8000_0001,
        &65_535_u32.to_be_bytes(),
    ));
    raw_stream.extend_from_slice(&encode_raw_frame(
        H2_FRAME_TYPE_DATA,
        0x01,
        0x8000_0001,
        b"deterministic-payload",
    ));

    let mut tap = H2WireFrameTap::new(true);
    let mut observed_data_bytes = 0_usize;
    for (idx, chunk) in raw_stream.chunks(3).enumerate() {
        if idx % 2 == 0 {
            for single in chunk {
                observed_data_bytes += tap.observe_wire_bytes(std::slice::from_ref(single));
            }
        } else {
            observed_data_bytes += tap.observe_wire_bytes(chunk);
        }
    }
    let snap = tap.snapshot();
    assert!(snap.clean_frame_boundary);
    assert_eq!(snap.connection_window_updates, 1);
    assert_eq!(snap.stream_window_updates, 1);
    assert_eq!(snap.total_window_updates(), 2);
    assert_eq!(snap.data_frames, 1);
    assert_eq!(snap.data_payload_bytes, b"deterministic-payload".len());
    assert_eq!(observed_data_bytes, b"deterministic-payload".len());

    // 2. Verify BDP link backpressure when pipe capacity is saturated and clean wakeup on drain.
    let (mut client_ep, mut server_ep, small_link) = create_virtual_bdp_link(Duration::ZERO, 64);
    let mut framed_wire = Vec::new();
    framed_wire.extend_from_slice(H2_CLIENT_PREFACE);
    framed_wire.extend_from_slice(&encode_raw_frame(
        H2_FRAME_TYPE_DATA,
        0x00,
        1,
        &[0x5A_u8; 40],
    ));
    framed_wire.extend_from_slice(&encode_raw_frame(
        H2_FRAME_TYPE_DATA,
        0x01,
        1,
        &[0xA5_u8; 40],
    ));
    let expected_wire = framed_wire.clone();

    let write_task = tokio::spawn(async move {
        client_ep
            .write_all(&framed_wire)
            .await
            .expect("write_all across backpressured pipe should succeed");
        client_ep
            .shutdown()
            .await
            .expect("pipe shutdown should succeed");
    });
    let mut drained = Vec::new();
    let mut temp = [0_u8; 32];
    loop {
        let count = tokio::io::AsyncReadExt::read(&mut server_ep, &mut temp)
            .await
            .expect("pipe read should succeed");
        if count == 0 {
            break;
        }
        drained.extend_from_slice(&temp[..count]);
    }
    write_task.await.expect("writer task should complete");
    assert_eq!(drained, expected_wire);
    assert_eq!(small_link.server_receive_pool.held_bytes(), 80);
    small_link.server_receive_pool.consume_and_release(80);
    assert!(small_link.buffer_tracker.peak_bytes() <= 64 + 80);
    assert_eq!(small_link.buffer_tracker.live_bytes(), 0);

    // 3. Verify zero-delay end-to-end HTTP/2 transfer, deterministic WINDOW_UPDATE drop, and zero-leak teardown.
    let fast_payload_bytes = 256 * 1024;
    let baseline = run_transfer_case(
        TransferDirection::DownlinkServerToClient,
        WindowProfile::BaselineRfcDefaults,
        fast_payload_bytes,
        Duration::ZERO,
    )
    .await
    .expect("zero-delay baseline transfer should succeed");
    let aligned = run_transfer_case(
        TransferDirection::DownlinkServerToClient,
        WindowProfile::AlignedReceiveWindows,
        fast_payload_bytes,
        Duration::ZERO,
    )
    .await
    .expect("zero-delay aligned transfer should succeed");

    assert_eq!(baseline.payload_bytes, fast_payload_bytes);
    assert_eq!(aligned.payload_bytes, fast_payload_bytes);
    assert_eq!(baseline.residual_buffered_bytes, 0);
    assert_eq!(aligned.residual_buffered_bytes, 0);
    // Protocol-derived floor: every baseline WINDOW_UPDATE increment is capped by the
    // 65,535 B target window, so returning `payload - 65,535` bytes needs at least
    // `ceil((payload - 65,535) / 65,535)` updates on each of the stream and connection levels.
    let baseline_floor = minimum_baseline_window_updates_per_level(fast_payload_bytes);
    assert!(
        baseline.stream_window_updates >= baseline_floor
            && baseline.connection_window_updates >= baseline_floor,
        "baseline WINDOW_UPDATE counts below RFC 9113 floor {baseline_floor}: {baseline:?}"
    );
    // Aligned windows exceed 256 KiB, so only the two initial connection-level window
    // raises (client 4 MiB and server 4 MiB) may appear on the wire.
    assert!(
        aligned.stream_window_updates == 0 && aligned.connection_window_updates <= 2,
        "aligned windows should not need per-chunk WINDOW_UPDATE at 256 KiB: {aligned:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "on-demand 100ms RTT HTTP/2 receive-window benchmark; run explicitly with --ignored --nocapture"]
async fn high_rtt_h2_receive_window_before_vs_after_benchmark() {
    let downlink_before = run_transfer_case(
        TransferDirection::DownlinkServerToClient,
        WindowProfile::BaselineRfcDefaults,
        BENCHMARK_PAYLOAD_BYTES,
        BENCHMARK_ONE_WAY_DELAY,
    )
    .await
    .expect("100ms RTT downlink baseline transfer failed");

    let downlink_after = run_transfer_case(
        TransferDirection::DownlinkServerToClient,
        WindowProfile::AlignedReceiveWindows,
        BENCHMARK_PAYLOAD_BYTES,
        BENCHMARK_ONE_WAY_DELAY,
    )
    .await
    .expect("100ms RTT downlink aligned transfer failed");

    let uplink_before = run_transfer_case(
        TransferDirection::UplinkClientToServer,
        WindowProfile::BaselineRfcDefaults,
        BENCHMARK_PAYLOAD_BYTES,
        BENCHMARK_ONE_WAY_DELAY,
    )
    .await
    .expect("100ms RTT uplink baseline transfer failed");

    let uplink_after = run_transfer_case(
        TransferDirection::UplinkClientToServer,
        WindowProfile::AlignedReceiveWindows,
        BENCHMARK_PAYLOAD_BYTES,
        BENCHMARK_ONE_WAY_DELAY,
    )
    .await
    .expect("100ms RTT uplink aligned transfer failed");

    let cases = [downlink_before, downlink_after, uplink_before, uplink_after];
    print_comparison_report(&cases);

    let max_allowed_aligned_peak =
        usize::try_from(ALIGNED_CONNECTION_WINDOW_BYTES).expect("4 MiB fits in usize") + 256 * 1024;
    let max_allowed_baseline_peak =
        usize::try_from(RFC_DEFAULT_WINDOW_BYTES).expect("65,535 fits in usize") + 192 * 1024;

    for metric in &cases {
        assert_eq!(metric.payload_bytes, BENCHMARK_PAYLOAD_BYTES);
        assert_eq!(
            metric.residual_buffered_bytes, 0,
            "non-zero residual buffered bytes after teardown for {:?} {:?}",
            metric.direction, metric.profile
        );
        assert!(metric.peak_buffered_bytes > 0);
    }

    // Bounded peak memory assertions.
    assert!(
        downlink_before.peak_buffered_bytes <= max_allowed_baseline_peak,
        "downlink baseline peak {} exceeded ceiling {}",
        downlink_before.peak_buffered_bytes,
        max_allowed_baseline_peak
    );
    assert!(
        uplink_before.peak_buffered_bytes <= max_allowed_baseline_peak,
        "uplink baseline peak {} exceeded ceiling {}",
        uplink_before.peak_buffered_bytes,
        max_allowed_baseline_peak
    );
    assert!(
        downlink_after.peak_buffered_bytes <= max_allowed_aligned_peak
            && downlink_after.peak_buffered_bytes > downlink_before.peak_buffered_bytes,
        "downlink aligned peak {} should expand BDP utilization while staying <= {}",
        downlink_after.peak_buffered_bytes,
        max_allowed_aligned_peak
    );
    assert!(
        uplink_after.peak_buffered_bytes <= max_allowed_aligned_peak
            && uplink_after.peak_buffered_bytes > uplink_before.peak_buffered_bytes,
        "uplink aligned peak {} should expand BDP utilization while staying <= {}",
        uplink_after.peak_buffered_bytes,
        max_allowed_aligned_peak
    );

    // Deterministic wire WINDOW_UPDATE frame reduction assertions.
    let baseline_floor = minimum_baseline_window_updates_per_level(BENCHMARK_PAYLOAD_BYTES);
    for (label, before, after) in [
        ("downlink", &downlink_before, &downlink_after),
        ("uplink", &uplink_before, &uplink_after),
    ] {
        assert!(
            before.stream_window_updates >= baseline_floor
                && before.connection_window_updates >= baseline_floor,
            "{label} baseline WINDOW_UPDATE counts below RFC 9113 floor {baseline_floor}: {before:?}"
        );
        assert!(
            after.total_window_updates.saturating_mul(4) <= before.total_window_updates,
            "{label} aligned windows should cut wire WINDOW_UPDATE frames by at least 4x: before={before:?}, after={after:?}"
        );
    }

    // Causal order-of-magnitude High-RTT throughput gain assertion (wide margin against scheduler jitter).
    assert!(
        downlink_after.throughput_mib_per_sec > downlink_before.throughput_mib_per_sec * 3.0,
        "expected large downlink High-RTT throughput gain: before={:.2} MiB/s vs after={:.2} MiB/s",
        downlink_before.throughput_mib_per_sec,
        downlink_after.throughput_mib_per_sec
    );
    assert!(
        uplink_after.throughput_mib_per_sec > uplink_before.throughput_mib_per_sec * 3.0,
        "expected large uplink High-RTT throughput gain: before={:.2} MiB/s vs after={:.2} MiB/s",
        uplink_before.throughput_mib_per_sec,
        uplink_after.throughput_mib_per_sec
    );
}
