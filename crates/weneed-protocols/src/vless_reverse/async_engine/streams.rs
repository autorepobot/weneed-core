// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use weneed_reality_server_flight::CancellationToken;

use crate::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
use crate::vision_transforms::{VisionDownlink, VisionUplink};
use crate::vless_raw_io::{RawReader, RawWriter, VlessRawUploadEnd};

use super::super::ledger::WorkerPoolLedger;
use super::super::wire::{
    MAX_MUX_META_LEN, MAX_MUX_TCP_CHUNK, MAX_MUX_UDP_PAYLOAD, MUX_OPT_DATA, MuxFrame, MuxStatus,
    MuxTarget, ReverseWireError, decode_mux_metadata, encode_mux_frame,
};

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
    },
    Vision {
        io: BoxedWriteHalf,
        downlink: Box<VisionDownlink>,
    },
    ClientRaw {
        writer: RawWriter,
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
            } => {
                loop {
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
                }
            }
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
    pub(super) async fn write_all_raw(&mut self, mut data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain { io } => {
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
            Self::ClientRaw { writer } => {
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

    pub(super) async fn shutdown(&mut self) {
        match self {
            Self::Plain { io } | Self::Vision { io, .. } => {
                let _ = io.flush().await;
                let _ = io.shutdown().await;
            }
            Self::ClientRaw { writer } => {
                let _ = writer.finish_upload().await;
                let _ = writer.close_session().await;
            }
        }
    }
}

/// Dedicated multi-threaded Tokio runtime owning all reverse worker loops.
/// Dropped safely from either sync or async contexts.
pub struct ReverseIoRuntime {
    pub(super) runtime: Mutex<Option<tokio::runtime::Runtime>>,
    pub(super) active_tasks: Arc<AtomicUsize>,
    pub(super) idle_notify: Arc<Notify>,
}

pub(super) struct TaskTrackGuard {
    pub(super) active_tasks: Arc<AtomicUsize>,
    pub(super) idle_notify: Arc<Notify>,
}

impl Drop for TaskTrackGuard {
    fn drop(&mut self) {
        if self.active_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_notify.notify_waiters();
        }
    }
}

impl ReverseIoRuntime {
    /// Builds a dedicated multi-threaded Tokio runtime for reverse worker loops.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if Tokio fails to spawn the worker threads.
    pub fn new(label: &str) -> io::Result<Arc<Self>> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name(label)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()?;
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            active_tasks: Arc::new(AtomicUsize::new(0)),
            idle_notify: Arc::new(Notify::new()),
        }))
    }

    pub(super) fn spawn_tracked<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let guard = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rt) = guard.as_ref() else {
            return;
        };
        self.active_tasks.fetch_add(1, Ordering::AcqRel);
        let track = TaskTrackGuard {
            active_tasks: Arc::clone(&self.active_tasks),
            idle_notify: Arc::clone(&self.idle_notify),
        };
        rt.spawn(async move {
            let _track = track;
            Box::pin(fut).await;
        });
    }

    pub(super) fn wait_idle_sync(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let guard = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rt) = guard.as_ref() else {
            return true;
        };
        rt.block_on(async {
            while self.active_tasks.load(Ordering::Acquire) > 0 {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return false;
                };
                let notified = self.idle_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_tasks.load(Ordering::Acquire) == 0 {
                    return true;
                }
                let _ = tokio::time::timeout(rem, notified).await;
            }
            true
        })
    }
}

impl Drop for ReverseIoRuntime {
    fn drop(&mut self) {
        let Some(rt) = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            let _ = std::thread::Builder::new()
                .name("weneed-reverse-drop".to_owned())
                .spawn(move || {
                    rt.shutdown_timeout(Duration::from_secs(2));
                });
        } else {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

// -----------------------------------------------------------------------
// Outbound TCP/UDP Substream Adapters (used by PortalOutboundEndpoint)
// -----------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct SubstreamCloser {
    pub(super) session_id: u16,
    pub(super) worker_id: u64,
    pub(super) writer_tx: mpsc::Sender<MuxFrame>,
    pub(super) ledger: Arc<Mutex<WorkerPoolLedger>>,
    pub(super) substreams: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
    pub(super) drain_notify: Arc<Notify>,
    pub(super) ended: Arc<AtomicBool>,
}

impl SubstreamCloser {
    pub(super) fn emit_end(&self) {
        if !self.ended.swap(true, Ordering::AcqRel) {
            let _ = self.writer_tx.try_send(MuxFrame {
                session_id: self.session_id,
                status: MuxStatus::End,
                opt: 0,
                target: None,
                endpoints: None,
                payload: None,
            });
            self.substreams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.session_id);
            let reap = self
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .substream_ended(self.worker_id);
            if reap {
                self.drain_notify.notify_waiters();
            }
        }
    }

    pub(super) async fn finish_end(&self) {
        if !self.ended.swap(true, Ordering::AcqRel) {
            let _ = self
                .writer_tx
                .send(MuxFrame {
                    session_id: self.session_id,
                    status: MuxStatus::End,
                    opt: 0,
                    target: None,
                    endpoints: None,
                    payload: None,
                })
                .await;
            self.substreams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.session_id);
            let reap = self
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .substream_ended(self.worker_id);
            if reap {
                self.drain_notify.notify_waiters();
            }
        }
    }
}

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
}

impl Drop for ReverseStreamWriter {
    fn drop(&mut self) {
        self.closer.emit_end();
    }
}

impl NativeSocksWrite for ReverseStreamWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        for chunk in input.chunks(MAX_MUX_TCP_CHUNK) {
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
        }
        Ok(input.len())
    }


    async fn close_session(&mut self) -> io::Result<()> {
        self.closer.finish_end().await;
        Ok(())
    }

    fn abort_session(&self) {
        self.cancel.cancel();
        self.closer.emit_end();
    }
}

impl NativeStreamingWrite for ReverseStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        self.closer.finish_end().await;
        let at = *self.end_at.get_or_insert_with(Instant::now);
        Ok(VlessRawUploadEnd::TcpWriteShutdown { at })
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

impl Drop for ReverseUdpWriter {
    fn drop(&mut self) {
        self.closer.emit_end();
    }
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

    /// Gracefully ends the reverse UDP substream.
    ///
    /// # Errors
    /// Currently infallible; returns [`io::Result`] to match the protocol UDP writer interface.
    pub async fn close(&mut self) -> io::Result<()> {
        self.closer.finish_end().await;
        Ok(())
    }
}

// -----------------------------------------------------------------------
// Portal Pool & Worker Engine
// -----------------------------------------------------------------------

