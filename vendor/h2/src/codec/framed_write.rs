use crate::codec::UserError;
use crate::codec::UserError::*;
use crate::frame::{self, Frame, FrameSize};
use crate::hpack;

use bytes::{Buf, BufMut, BytesMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self.
// HEADERS / PUSH_PROMISE / CONTINUATION always frame against the peer's
// negotiated SETTINGS_MAX_FRAME_SIZE so small local DATA alignment caps do not
// split header blocks into excessive CONTINUATION frames.
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_peer_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug)]
pub struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    /// Observation epoch advanced only after all codec bytes and the carrier's
    /// flush have completed; copying a small DATA frame is not a wire write.
    flush_epoch: u64,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    peer_max_frame_size: FrameSize,

    /// Optional local upper bound on outgoing frame payloads (for outer TLS record alignment).
    /// Does not modify the local SETTINGS_MAX_FRAME_SIZE advertised to the peer.
    local_max_frame_size: Option<FrameSize>,

    /// Chain payloads bigger than this.
    chain_threshold: usize,

    /// Min buffer required to attempt to write a frame
    min_buffer_capacity: usize,
}

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Initialize the connection with this amount of write buffer.
///
/// The minimum MAX_FRAME_SIZE is 16kb, so always be able to send a HEADERS
/// frame that big.
const DEFAULT_BUFFER_CAPACITY: usize = 16 * 1_024;

/// Minimum safe local outgoing DATA frame payload cap, kept at
/// `CHAIN_THRESHOLD` (256) so `record_budget = local + HEADER_LEN >= 265`
/// remains compatible with `min_buffer_capacity` under vectored I/O.
pub(crate) const MIN_LOCAL_MAX_FRAME_SIZE: FrameSize = CHAIN_THRESHOLD as FrameSize;

/// Chain payloads bigger than this when vectored I/O is enabled. The remote
/// will never advertise a max frame size less than this (well, the spec says
/// the max frame size can't be less than 16kb, so not even close).
const CHAIN_THRESHOLD: usize = 256;

/// Chain payloads bigger than this when vectored I/O is **not** enabled.
/// A larger value in this scenario will reduce the number of small and
/// fragmented data being sent, and hereby improve the throughput.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = 1024;

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub fn new(inner: T) -> FramedWrite<T, B> {
        let chain_threshold = if inner.is_write_vectored() {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        FramedWrite {
            inner,
            final_flush_done: false,
            flush_epoch: 0,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(DEFAULT_BUFFER_CAPACITY)),
                next: None,
                last_data_frame: None,
                peer_max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                local_max_frame_size: None,
                chain_threshold,
                min_buffer_capacity: chain_threshold + frame::HEADER_LEN,
            },
        }
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            // Try flushing
            ready!(self.flush(cx))?;

            if !self.encoder.has_capacity() {
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Returns whether a frame can be buffered without first flushing the
    /// underlying I/O object.
    pub(crate) fn has_capacity(&self) -> bool {
        self.encoder.has_capacity()
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let span = tracing::trace_span!("FramedWrite::flush");
        let _e = span.enter();

        loop {
            while !self.encoder.is_empty() {
                let n = match self.encoder.next {
                    Some(Next::Data(ref mut frame)) => {
                        tracing::trace!(queued_data_frame = true);
                        let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ => {
                        tracing::trace!(queued_data_frame = false);
                        ready!(poll_write_buf(
                            Pin::new(&mut self.inner),
                            cx,
                            &mut self.encoder.buf
                        ))?
                    }
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;

        self.flush_epoch = self.flush_epoch.saturating_add(1);

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[must_use]
enum ControlFlow {
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        let span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);
        let _e = span.enter();

        tracing::debug!(frame = ?item, "send");

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(PayloadTooBig);
                }

                if len >= self.chain_threshold {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    if self.buf.get_ref().remaining() < self.chain_threshold {
                        let extra_bytes = self.chain_threshold - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded settings");
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded go_away");
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded ping");
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded window_update");
            }

            Frame::Priority(_) => {
                /*
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority; rem={:?}", self.buf.remaining());
                */
                unimplemented!();
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded reset");
            }
        }

        Ok(())
    }

    fn has_capacity(&self) -> bool {
        if self.next.is_some() {
            return false;
        }
        let pending = self.buf.get_ref().len();
        if self.buf.get_ref().capacity() - pending < self.min_buffer_capacity {
            return false;
        }
        if pending == 0 {
            return true;
        }
        match self.record_budget() {
            Some(budget) => budget.saturating_sub(pending) >= self.min_buffer_capacity,
            None => true,
        }
    }

    fn is_empty(&self) -> bool {
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_peer_frame_size(&self) -> usize {
        self.peer_max_frame_size as usize
    }

    fn max_frame_size(&self) -> usize {
        match self.local_max_frame_size {
            Some(local) => (self.peer_max_frame_size.min(local)) as usize,
            None => self.peer_max_frame_size as usize,
        }
    }

    fn record_budget(&self) -> Option<usize> {
        self.local_max_frame_size
            .map(|local| (local as usize).saturating_add(frame::HEADER_LEN))
    }

    fn max_next_data_frame_size(&self) -> usize {
        let max = self.max_frame_size();
        let pending = self.buf.get_ref().len();
        if pending == 0 {
            return max;
        }
        match self.record_budget() {
            Some(budget) => max.min(
                budget
                    .saturating_sub(pending)
                    .saturating_sub(frame::HEADER_LEN),
            ),
            None => max,
        }
    }

    fn needs_flush_before_headers(&self) -> bool {
        self.record_budget().is_some() && !self.buf.get_ref().is_empty()
    }

    fn can_buffer_frame_len(&self, encoded_len: usize) -> bool {
        let pending = self.buf.get_ref().len();
        if pending == 0 {
            return true;
        }
        match self.record_budget() {
            Some(budget) => pending.saturating_add(encoded_len) <= budget,
            None => true,
        }
    }
}

impl<T, B> FramedWrite<T, B> {
    pub fn flush_epoch(&self) -> u64 {
        self.flush_epoch
    }
    /// Returns the max frame size that can be sent
    #[cfg(any(test, feature = "unstable"))]
    pub fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Returns the max DATA payload bytes that can fit into the current record budget.
    pub(crate) fn max_next_data_frame_size(&self) -> usize {
        self.encoder.max_next_data_frame_size()
    }

    /// Returns whether an already-sized encoded frame fits within the remaining record budget.
    pub(crate) fn can_buffer_frame_len(&self, encoded_len: usize) -> bool {
        self.encoder.can_buffer_frame_len(encoded_len)
    }

    /// Returns whether uncommitted bytes must be flushed before encoding an unsized
    /// `HEADERS` / `PUSH_PROMISE` block under an active local record budget.
    pub(crate) fn needs_flush_before_headers(&self) -> bool {
        self.encoder.needs_flush_before_headers()
    }

    /// Set the peer's max frame size.
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.peer_max_frame_size = val as FrameSize;
    }

    /// Set an optional local upper bound on outgoing frame payloads.
    pub fn set_local_max_frame_size(&mut self, val: Option<FrameSize>) {
        self.encoder.local_max_frame_size =
            val.map(|v| v.clamp(MIN_LOCAL_MAX_FRAME_SIZE, frame::MAX_MAX_FRAME_SIZE));
    }

    /// Set the peer's header table size.
    pub fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    /// Retrieve the last data frame that has been sent
    pub fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}

#[cfg(test)]
mod frame_budget_tests {
    use super::*;

    struct NullIo;

    impl AsyncWrite for NullIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn local_send_cap_survives_larger_peer_settings_and_shrinks_around_control_bytes() {
        let mut fw: FramedWrite<NullIo, bytes::Bytes> = FramedWrite::new(NullIo);
        fw.set_local_max_frame_size(Some(16_375));
        assert_eq!(fw.max_frame_size(), 16_375);
        assert_eq!(fw.max_next_data_frame_size(), 16_375);

        // Simulated remote SETTINGS_MAX_FRAME_SIZE larger than local TLS budget.
        fw.set_max_frame_size(32_768);
        assert_eq!(fw.max_frame_size(), 16_375);
        assert_eq!(fw.encoder.record_budget(), Some(16_384));

        // Pre-buffered WINDOW_UPDATE (13 bytes) leaves 16_384 - 13 - 9 = 16_362 bytes for DATA.
        fw.encoder.buf.get_mut().extend_from_slice(&[0_u8; 13]);
        assert_eq!(fw.max_next_data_frame_size(), 16_362);
        assert!(fw.can_buffer_frame_len(16_371));
        assert!(!fw.can_buffer_frame_len(16_372));

        // Pre-buffered control bytes approaching record_budget refuse further buffering until flush.
        fw.encoder.buf.get_mut().extend_from_slice(&[0_u8; 16_363]);
        assert_eq!(fw.max_next_data_frame_size(), 0);
        assert!(!fw.can_buffer_frame_len(9));

        // Tiny local caps are clamped to MIN_LOCAL_MAX_FRAME_SIZE (256) for DATA,
        // while peer_max_frame_size used by HEADERS/CONTINUATION remains intact.
        fw.set_local_max_frame_size(Some(1));
        assert_eq!(fw.max_frame_size(), MIN_LOCAL_MAX_FRAME_SIZE as usize);
        assert_eq!(fw.encoder.max_peer_frame_size(), 32_768);
        assert_eq!(
            fw.encoder.record_budget(),
            Some(MIN_LOCAL_MAX_FRAME_SIZE as usize + frame::HEADER_LEN)
        );
    }

    #[tokio::test]
    async fn builder_max_send_frame_size_keeps_advertised_settings_default() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let client_task = tokio::spawn(async move {
            let mut builder = crate::client::Builder::new();
            builder.max_send_frame_size(16_375);
            let (mut send_req, conn) = builder
                .handshake::<_, bytes::Bytes>(client_io)
                .await
                .expect("client handshake");
            let conn_task = tokio::spawn(conn);
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://example.test/upload")
                .body(())
                .expect("request");
            let (_resp, mut body) = send_req.send_request(req, false).expect("open stream");
            body.send_data(bytes::Bytes::from(vec![0x42_u8; 16_384]), true)
                .expect("send data");
            drop(send_req);
            drop(conn_task);
        });

        let mut preface = [0_u8; 24];
        tokio::io::AsyncReadExt::read_exact(&mut server_io, &mut preface)
            .await
            .expect("client preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut hdr = [0_u8; 9];
        tokio::io::AsyncReadExt::read_exact(&mut server_io, &mut hdr)
            .await
            .expect("settings header");
        assert_eq!(hdr[3], 0x04, "first client frame must be SETTINGS");
        let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
        let mut payload = vec![0_u8; len];
        tokio::io::AsyncReadExt::read_exact(&mut server_io, &mut payload)
            .await
            .expect("settings payload");
        for entry in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            assert_ne!(
                (id, val),
                (5, 16_375),
                "local max_send_frame_size must never alter advertised SETTINGS_MAX_FRAME_SIZE"
            );
        }
        client_task.abort();
    }
}
