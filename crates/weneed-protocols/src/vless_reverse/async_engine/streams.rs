// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::vless_raw_io::{RawReader, RawWriter, VlessRawUploadEnd};
use weneed_stream_transport::vision_transforms::{VisionDownlink, VisionUplink};

use super::super::wire::{
    CONTROL_SESSION_ID, MAX_MUX_META_LEN, MAX_MUX_TCP_CHUNK, MAX_MUX_UDP_PAYLOAD, MUX_OPT_DATA,
    MuxFrame, MuxStatus, MuxTarget, ReverseWireError, decode_mux_metadata, encode_mux_frame,
};
use super::substreams::SubstreamCloser;

const MUX_DATA_FRAME_OVERHEAD: usize = 8;

pub(super) const fn reverse_pair_payload_cap(carrier_write_budget: Option<usize>) -> Option<usize> {
    let Some(budget) = carrier_write_budget else {
        return None;
    };
    let payload_cap = budget.saturating_sub(MUX_DATA_FRAME_OVERHEAD * 2);
    if payload_cap > MAX_MUX_TCP_CHUNK && payload_cap <= MAX_MUX_TCP_CHUNK * 2 {
        Some(payload_cap)
    } else {
        None
    }
}

fn copy_prefix(src: &[u8], dst: &mut [u8]) -> usize {
    let n = src.len().min(dst.len());
    if let (Some(dst_slice), Some(src_slice)) = (dst.get_mut(..n), src.get(..n)) {
        dst_slice.copy_from_slice(src_slice);
    }
    n
}

pub(super) const SUBSTREAM_CHANNEL_CAP: usize = 256;
pub(super) const WRITER_CMD_CAP: usize = 512;

pub(super) trait ReverseReadStream: AsyncRead + Unpin + Send {}
impl<T: AsyncRead + Unpin + Send> ReverseReadStream for T {}

pub(super) trait ReverseWriteStream: AsyncWrite + Unpin + Send {}
impl<T: AsyncWrite + Unpin + Send> ReverseWriteStream for T {}

pub(super) type BoxedReadHalf = Pin<Box<dyn ReverseReadStream>>;
pub(super) type BoxedWriteHalf = Pin<Box<dyn ReverseWriteStream>>;

pub(super) enum WorkerReadHalf {
    Plain {
        prefix: Vec<u8>,
        prefix_off: usize,
        io: BoxedReadHalf,
    },
    Vision {
        io: BoxedReadHalf,
        prefix: Vec<u8>,
        uplink: Box<VisionUplink>,
        fill: Vec<u8>,
        eof: bool,
    },
    ClientRaw {
        reader: Box<RawReader>,
        buf: Vec<u8>,
        off: usize,
    },
}

pub(super) enum WorkerWriteHalf {
    Plain {
        io: BoxedWriteHalf,
        carrier_write_budget: Option<usize>,
    },
    Vision {
        io: BoxedWriteHalf,
        downlink: Box<VisionDownlink>,
    },
    ClientRaw {
        writer: RawWriter,
        carrier_write_budget: Option<usize>,
    },
}

impl WorkerReadHalf {
    pub(super) async fn read_chunk(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain {
                prefix,
                prefix_off,
                io,
            } => {
                if let Some(avail) = prefix.get(*prefix_off..).filter(|s| !s.is_empty()) {
                    let n = copy_prefix(avail, out);
                    *prefix_off += n;
                    if *prefix_off >= prefix.len() {
                        *prefix = Vec::new();
                        *prefix_off = 0;
                    }
                    return Ok(n);
                }
                io.read(out).await
            }
            Self::Vision {
                io,
                prefix,
                uplink,
                fill,
                eof,
            } => loop {
                if !uplink.output().is_empty() {
                    let avail = uplink.output();
                    let n = copy_prefix(avail, out);
                    uplink.consume(n).map_err(io::Error::other)?;
                    if uplink.is_direct() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vision direct bypass forbidden on vlessReverse",
                        ));
                    }
                    return Ok(n);
                }
                if *eof {
                    return Ok(0);
                }
                if !prefix.is_empty() {
                    let p = std::mem::take(prefix);
                    uplink.push(&p).map_err(io::Error::other)?;
                    continue;
                }
                let n = io.read(fill).await?;
                if n == 0 {
                    *eof = true;
                    uplink.finish().map_err(io::Error::other)?;
                } else {
                    let Some(slice) = fill.get(..n) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vision read exceeded fill buffer",
                        ));
                    };
                    uplink.push(slice).map_err(io::Error::other)?;
                }
            },
            Self::ClientRaw { reader, buf, off } => {
                if let Some(avail) = buf.get(*off..).filter(|s| !s.is_empty()) {
                    let n = copy_prefix(avail, out);
                    *off += n;
                    if *off >= buf.len() {
                        *off = 0;
                        buf.clear();
                    }
                    return Ok(n);
                }
                reader.read(out).await
            }
        }
    }

    pub(super) async fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            let n = self.read_chunk(dst).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let (_, rest) = dst.split_at_mut_checked(n).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk read exceeded destination slice",
                )
            })?;
            dst = rest;
        }
        Ok(())
    }

    pub(super) async fn read_mux_frame(&mut self) -> Result<MuxFrame, ReverseWireError> {
        let mut len_buf = [0u8; 2];
        self.read_exact_bytes(&mut len_buf).await?;
        let meta_len = usize::from(u16::from_be_bytes(len_buf));
        if !(4..=MAX_MUX_META_LEN).contains(&meta_len) {
            return Err(ReverseWireError::MetaLengthOutOfRange(meta_len));
        }
        let mut meta = vec![0u8; meta_len];
        self.read_exact_bytes(&mut meta).await?;
        let mut frame = decode_mux_metadata(&meta)?;
        if frame.opt & MUX_OPT_DATA != 0 {
            let mut plen_buf = [0u8; 2];
            self.read_exact_bytes(&mut plen_buf).await?;
            let plen = usize::from(u16::from_be_bytes(plen_buf));
            let mut payload = vec![0u8; plen];
            if plen > 0 {
                self.read_exact_bytes(&mut payload).await?;
            }
            frame.payload = Some(payload);
        }
        Ok(frame)
    }
}

impl WorkerWriteHalf {
    pub(super) const fn carrier_write_budget(&self) -> Option<usize> {
        match self {
            Self::Plain {
                carrier_write_budget,
                ..
            }
            | Self::ClientRaw {
                carrier_write_budget,
                ..
            } => *carrier_write_budget,
            Self::Vision { .. } => None,
        }
    }

    pub(super) async fn write_all_raw(&mut self, mut data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain { io, .. } => {
                io.write_all(data).await?;
                io.flush().await
            }
            Self::Vision { io, downlink } => {
                while !data.is_empty() {
                    let take = data.len().min(MAX_MUX_TCP_CHUNK);
                    let (head, rest) = data.split_at_checked(take).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vision chunk split exceeded input slice",
                        )
                    })?;
                    downlink.start(head).map_err(io::Error::other)?;
                    while !downlink.is_idle() {
                        if downlink.is_direct() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Vision direct bypass forbidden on vlessReverse",
                            ));
                        }
                        let chunk = downlink.output().to_vec();
                        if !chunk.is_empty() {
                            io.write_all(&chunk).await?;
                        }
                        downlink.consume(chunk.len()).map_err(io::Error::other)?;
                    }
                    if downlink.is_direct() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vision direct bypass forbidden on vlessReverse",
                        ));
                    }
                    data = rest;
                }
                io.flush().await
            }
            Self::ClientRaw { writer, .. } => {
                while !data.is_empty() {
                    let n = writer.write(data).await?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    let (_, rest) = data.split_at_checked(n).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "raw writer exceeded input slice",
                        )
                    })?;
                    data = rest;
                }
                Ok(())
            }
        }
    }

    pub(super) async fn send_mux_frame(&mut self, frame: MuxFrame) -> io::Result<()> {
        let encoded = encode_mux_frame(&frame).map_err(io::Error::other)?;
        self.write_all_raw(&encoded).await
    }

    pub(super) async fn send_mux_frames_coalesced(
        &mut self,
        first: MuxFrame,
        writer_rx: &mut mpsc::Receiver<MuxFrame>,
        pending: &mut Option<MuxFrame>,
        allow_coalesce: bool,
    ) -> io::Result<bool> {
        let mut saw_ctrl_end =
            first.session_id == CONTROL_SESSION_ID && first.status == MuxStatus::End;
        let mut encoded = encode_mux_frame(&first).map_err(io::Error::other)?;
        if allow_coalesce
            && !saw_ctrl_end
            && let Some(budget) = self.carrier_write_budget()
            && encoded.len() < budget
            && let Ok(second) = writer_rx.try_recv()
        {
            let second_end =
                second.session_id == CONTROL_SESSION_ID && second.status == MuxStatus::End;
            let second_encoded = encode_mux_frame(&second).map_err(io::Error::other)?;
            if encoded.len() + second_encoded.len() <= budget {
                encoded.extend_from_slice(&second_encoded);
                saw_ctrl_end |= second_end;
            } else {
                *pending = Some(second);
            }
        }
        self.write_all_raw(&encoded).await?;
        Ok(saw_ctrl_end)
    }

    /// Maximum duration a normally drained worker writer may spend flushing
    /// and sending a graceful transport FIN before falling back to abort.
    pub(super) const GRACEFUL_SHUTDOWN_BOUND: Duration = Duration::from_secs(2);

    pub(super) async fn shutdown(&mut self) {
        match self {
            Self::Plain { io, .. } | Self::Vision { io, .. } => {
                let _ = io.flush().await;
                let _ = io.shutdown().await;
            }
            Self::ClientRaw { writer, .. } => {
                let _ = writer.finish_upload().await;
                let _ = writer.close_session().await;
            }
        }
    }

    /// Runs graceful [`Self::shutdown`] within `bound`, falling back to
    /// [`Self::abort`] if the peer stalls past the deadline.
    pub(super) async fn shutdown_bounded(&mut self, bound: Duration) {
        let completed = tokio::select! {
            biased;
            () = tokio::time::sleep(bound) => false,
            () = self.shutdown() => true,
        };
        if !completed {
            self.abort();
        }
    }

    /// Concludes a worker write loop according to its exit reason:
    /// - `NormalDrain`: performs graceful shutdown raced against external
    ///   forced cancellation and `shutdown_bound`, aborting if interrupted or
    ///   timed out, then cancels `write_cancel` to wake the sibling read loop.
    /// - `ForcedCancel` / `IoError`: immediately cancels `write_cancel` and
    ///   aborts without attempting a potentially stalling `flush`/`shutdown`
    ///   or flushing a damaged/truncated Mux frame ahead of FIN.
    pub(super) async fn finish_write_loop(
        &mut self,
        exit: WriteLoopExit,
        write_cancel: &CancellationToken,
        inbound_cancel: Option<&CancellationToken>,
        shutdown_bound: Duration,
    ) {
        match exit {
            WriteLoopExit::NormalDrain => {
                let completed = tokio::select! {
                    biased;
                    () = write_cancel.cancelled() => false,
                    () = async {
                        match inbound_cancel {
                            Some(token) => token.cancelled().await,
                            None => std::future::pending().await,
                        }
                    } => false,
                    () = tokio::time::sleep(shutdown_bound) => false,
                    () = self.shutdown() => true,
                };
                if !completed {
                    self.abort();
                }
                write_cancel.cancel();
            }
            WriteLoopExit::ForcedCancel | WriteLoopExit::IoError => {
                write_cancel.cancel();
                self.abort();
            }
        }
    }

    /// Aborts the write half without flushing or sending a graceful FIN,
    /// avoiding stalls on backpressured `flush()` and preventing a truncated
    /// or damaged Mux frame from being flushed ahead of a graceful close.
    pub(super) fn abort(&mut self) {
        match self {
            Self::Plain { .. } | Self::Vision { .. } => {}
            Self::ClientRaw { writer, .. } => {
                writer.abort_session();
            }
        }
    }
}

/// Unified exit classification for Portal and Bridge worker write loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteLoopExit {
    /// All queued frames were delivered cleanly without cancellation or write error.
    NormalDrain,
    /// Forced cancellation interrupted the write loop before clean completion.
    ForcedCancel,
    /// Underlying transport write failed; stream framing may be truncated/damaged.
    IoError,
}

// -----------------------------------------------------------------------
// Outbound TCP/UDP Substream Adapters (used by PortalOutboundEndpoint)
// -----------------------------------------------------------------------

pub struct ReverseStreamReader {
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) buf: Vec<u8>,
    pub(super) off: usize,
    pub(super) cancel: CancellationToken,
}

impl NativeSocksRead for ReverseStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(avail) = self.buf.get(self.off..).filter(|s| !s.is_empty()) {
            let n = copy_prefix(avail, output);
            self.off += n;
            if self.off >= self.buf.len() {
                self.off = 0;
                self.buf.clear();
            }
            return Ok(n);
        }
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                pkt = self.rx.recv() => {
                    match pkt {
                        None => return Ok(0),
                        Some(data) if data.is_empty() => {}
                        Some(data) => {
                            let n = copy_prefix(&data, output);
                            if n < data.len() {
                                self.buf = data;
                                self.off = n;
                            }
                            return Ok(n);
                        }
                    }
                }
            }
        }
    }
}

pub struct ReverseStreamWriter {
    pub(super) session_id: u16,
    pub(super) writer_tx: mpsc::Sender<MuxFrame>,
    pub(super) closer: SubstreamCloser,
    pub(super) cancel: CancellationToken,
    pub(super) end_at: Option<Instant>,
    pub(super) pair_payload_cap: Option<usize>,
}

impl NativeSocksWrite for ReverseStreamWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.pair_payload_cap
    }

    async fn write(&mut self, mut input: &[u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let total = input.len();
        while !input.is_empty() {
            if input.len() > MAX_MUX_TCP_CHUNK
                && self
                    .pair_payload_cap
                    .is_some_and(|cap| input.len() <= cap)
                && let Ok(first_permit) = self.writer_tx.try_reserve()
            {
                if let Ok(second_permit) = self.writer_tx.try_reserve() {
                    let first_len = input.len().div_ceil(2);
                    let (first, second) = input.split_at_checked(first_len).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "reverse mux chunk split exceeded input slice",
                        )
                    })?;
                    first_permit.send(MuxFrame {
                        session_id: self.session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(first.to_vec()),
                    });
                    second_permit.send(MuxFrame {
                        session_id: self.session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(second.to_vec()),
                    });
                    break;
                }
                let take = input.len().min(MAX_MUX_TCP_CHUNK);
                let (chunk, rest) = input.split_at_checked(take).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reverse mux chunk split exceeded input slice",
                    )
                })?;
                first_permit.send(MuxFrame {
                    session_id: self.session_id,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: None,
                    endpoints: None,
                    payload: Some(chunk.to_vec()),
                });
                input = rest;
                continue;
            }
            let take = input.len().min(MAX_MUX_TCP_CHUNK);
            let (chunk, rest) = input.split_at_checked(take).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reverse mux chunk split exceeded input slice",
                )
            })?;
            let frame = MuxFrame {
                session_id: self.session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: None,
                endpoints: None,
                payload: Some(chunk.to_vec()),
            };
            self.writer_tx
                .send(frame)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            input = rest;
        }
        Ok(total)
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.closer.emit_end();
        std::future::ready(Ok(()))
    }

    fn abort_session(&self) {
        self.cancel.cancel();
        self.closer.emit_end();
    }
}

impl NativeStreamingWrite for ReverseStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    fn finish_upload(
        &mut self,
    ) -> impl Future<Output = io::Result<Self::EndObservation>> + Send + '_ {
        self.closer.emit_end();
        let at = *self.end_at.get_or_insert_with(Instant::now);
        std::future::ready(Ok(VlessRawUploadEnd::TcpWriteShutdown { at }))
    }
}

pub struct ReverseUploadReady {
    pub reader: ReverseStreamReader,
    pub writer: ReverseStreamWriter,
}

pub struct ReverseUdpReader {
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) cancel: CancellationToken,
}

impl ReverseUdpReader {
    /// Receives the next UDP datagram payload from the reverse mux substream.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::Interrupted`] on cancellation or [`io::ErrorKind::UnexpectedEof`] when the substream closes.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
            pkt = self.rx.recv() => pkt.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof)),
        }
    }
}

pub struct ReverseUdpWriter {
    pub(super) session_id: u16,
    pub(super) target: MuxTarget,
    pub(super) writer_tx: mpsc::Sender<MuxFrame>,
    pub(super) closer: SubstreamCloser,
    pub(super) cancel: CancellationToken,
}

impl ReverseUdpWriter {
    /// Sends one UDP datagram payload over the reverse mux substream.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if cancelled, if `payload` exceeds `MAX_MUX_UDP_PAYLOAD`, or if the worker writer channel is closed.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        if payload.len() > MAX_MUX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP datagram exceeds 64KiB Mux limit",
            ));
        }
        self.writer_tx
            .send(MuxFrame {
                session_id: self.session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: Some(self.target.clone()),
                endpoints: None,
                payload: Some(payload.to_vec()),
            })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Publish the terminal frame through the stream's reserved slot.
    pub fn close(&mut self) {
        self.closer.emit_end();
    }
}

#[cfg(test)]
mod frame_alignment_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    struct RecordingWrite(Arc<Mutex<Vec<usize>>>);

    impl AsyncWrite for RecordingWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().expect("lock writes").push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn reverse_pair_payload_cap_and_nonblocking_two_frame_coalescing() {
        assert_eq!(MAX_MUX_TCP_CHUNK, 8_192);
        assert_eq!(reverse_pair_payload_cap(Some(16_384)), Some(16_368));
        assert_eq!(reverse_pair_payload_cap(Some(16_375)), Some(16_359));
        assert_eq!(reverse_pair_payload_cap(Some(16_367)), Some(16_351));
        assert_eq!(reverse_pair_payload_cap(None), None);

        let recorded_sizes = Arc::new(Mutex::new(Vec::new()));
        let mut writer = WorkerWriteHalf::Plain {
            io: Box::pin(RecordingWrite(Arc::clone(&recorded_sizes))),
            carrier_write_budget: Some(16_384),
        };
        let (tx, mut rx) = mpsc::channel(4);
        let first = MuxFrame {
            session_id: 1,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(vec![0x11_u8; 8_184]),
        };
        let second = MuxFrame {
            session_id: 1,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(vec![0x22_u8; 8_184]),
        };
        tx.try_send(second).expect("queue second ready frame");
        let mut pending = None;
        let saw_end = writer
            .send_mux_frames_coalesced(first, &mut rx, &mut pending, true)
            .await
            .expect("coalesced write");
        assert!(!saw_end);
        assert!(pending.is_none());
        let recorded = recorded_sizes.lock().expect("lock writes").clone();
        assert_eq!(recorded, vec![16_384]);
    }
}
