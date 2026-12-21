// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::VlessUdpEncoding;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination as RouteDest;
#[cfg(feature = "udp-relay")]
use weneed_vless_wire::Destination;

#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
use crate::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
use crate::sing_mux::{SingMuxClientStream, TrackedMuxStream};
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::UdpDispatchError;
use crate::vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "udp-relay")]
use crate::vless_reverse::{MAX_MUX_UDP_PAYLOAD, MuxTarget};
use crate::vless_reverse::{
    MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxNet, MuxStatus, encode_mux_frame,
};

#[cfg(feature = "udp-relay")]
use super::{
    mux_target_to_route_udp, random_non_zero_global_id, route_dest_to_vless,
    vless_dest_to_route_udp,
};
use super::{
    MUX_CARRIER_KEEPALIVE, MUX_CHANNEL_CAP, MUX_WRITER_CAP, MuxWireMsg, encode_forward_mux_frame,
    read_forward_mux_frame, route_dest_to_mux_target,
};

// ============================================================================
// Forward `Mux.Cool` Client Session
// ============================================================================

pub(crate) struct MuxCoolCloser {
    pub(super) session_id: u16,
    pub(super) writer_tx: mpsc::Sender<MuxWireMsg>,
    pub(super) sent: Arc<AtomicBool>,
}

impl MuxCoolCloser {
    pub(super) fn emit_end(&self) {
        if !self.sent.swap(true, Ordering::AcqRel) {
            let _ = self.writer_tx.try_send(MuxWireMsg::plain(MuxFrame {
                session_id: self.session_id,
                status: MuxStatus::End,
                opt: 0,
                target: None,
                endpoints: None,
                payload: None,
            }));
        }
    }

    pub(super) async fn finish_end(&self) {
        if !self.sent.swap(true, Ordering::AcqRel) {
            let _ = self
                .writer_tx
                .send(MuxWireMsg::plain(MuxFrame {
                    session_id: self.session_id,
                    status: MuxStatus::End,
                    opt: 0,
                    target: None,
                    endpoints: None,
                    payload: None,
                }))
                .await;
        }
    }
}

#[derive(Clone)]
pub(super) enum MuxCoolSubstreamTx {
    Tcp(mpsc::Sender<Vec<u8>>),
    #[cfg(feature = "udp-relay")]
    Udp(mpsc::Sender<(Option<MuxTarget>, Vec<u8>)>),
}

pub(crate) struct MuxCoolClientSession {
    pub(super) writer_tx: mpsc::Sender<MuxWireMsg>,
    pub(super) substreams: Arc<Mutex<HashMap<u16, MuxCoolSubstreamTx>>>,
    pub(super) active_streams: Arc<AtomicUsize>,
    pub(super) next_sid: AtomicU32,
    #[cfg(feature = "udp-relay")]
    pub(super) udp_encoding: Option<VlessUdpEncoding>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    pub(super) tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn spawn_mux_cool_writer_task<W>(
    mut wr: W,
    mut writer_rx: mpsc::Receiver<MuxWireMsg>,
    cancel_w: CancellationToken,
    closed_w: Arc<AtomicBool>,
) -> JoinHandle<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(MUX_CARRIER_KEEPALIVE);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            tokio::select! {
                biased;
                () = cancel_w.cancelled() => break,
                _ = keepalive.tick() => {
                    let Ok(bytes) = encode_mux_frame(&MuxFrame {
                        session_id: 0,
                        status: MuxStatus::KeepAlive,
                        opt: 0,
                        target: None,
                        endpoints: None,
                        payload: None,
                    }) else {
                        break;
                    };
                    if wr.write_all(&bytes).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                }
                item = writer_rx.recv() => {
                    let Some(msg) = item else { break };
                    let Ok(bytes) = encode_forward_mux_frame(&msg.frame, msg.global_id) else {
                        break;
                    };
                    if wr.write_all(&bytes).await.is_err() || wr.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        closed_w.store(true, Ordering::Release);
        let _ = wr.shutdown().await;
    })
}

fn spawn_mux_cool_reader_task<R>(
    mut rd: R,
    subs_r: Arc<Mutex<HashMap<u16, MuxCoolSubstreamTx>>>,
    cancel_r: CancellationToken,
    closed_r: Arc<AtomicBool>,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                biased;
                () = cancel_r.cancelled() => break,
                r = read_forward_mux_frame(&mut rd) => r,
            };
            let Ok((frame, _gid)) = res else { break };
            match frame.status {
                MuxStatus::KeepAlive | MuxStatus::New => {}
                MuxStatus::Keep => {
                    if let Some(payload) = frame.payload
                        && !payload.is_empty()
                        && let Some(tx) = subs_r.lock().await.get(&frame.session_id).cloned()
                    {
                        match tx {
                            MuxCoolSubstreamTx::Tcp(tx) => {
                                let _ = tx.send(payload).await;
                            }
                            #[cfg(feature = "udp-relay")]
                            MuxCoolSubstreamTx::Udp(tx) => {
                                let _ = tx.send((frame.target, payload)).await;
                            }
                        }
                    }
                }
                MuxStatus::End => {
                    let tx = subs_r.lock().await.remove(&frame.session_id);
                    if let Some(tx) = tx {
                        if let Some(payload) = frame.payload
                            && !payload.is_empty()
                        {
                            match &tx {
                                MuxCoolSubstreamTx::Tcp(tx) => {
                                    let _ = tx.send(payload).await;
                                }
                                #[cfg(feature = "udp-relay")]
                                MuxCoolSubstreamTx::Udp(tx) => {
                                    let _ = tx.send((frame.target, payload)).await;
                                }
                            }
                        }
                        drop(tx);
                    }
                }
            }
        }
        closed_r.store(true, Ordering::Release);
        let mut guard = subs_r.lock().await;
        guard.clear();
    })
}

impl MuxCoolClientSession {
    pub(super) fn start<IO>(
        io: IO,
        #[cfg(feature = "udp-relay")] udp_encoding: Option<VlessUdpEncoding>,
        cancel: CancellationToken,
    ) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, wr) = tokio::io::split(io);
        let (writer_tx, writer_rx) = mpsc::channel::<MuxWireMsg>(MUX_WRITER_CAP);
        let substreams: Arc<Mutex<HashMap<u16, MuxCoolSubstreamTx>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let active_streams = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let writer_task = spawn_mux_cool_writer_task(
            wr,
            writer_rx,
            cancel.clone(),
            Arc::clone(&closed),
        );
        let reader_task = spawn_mux_cool_reader_task(
            rd,
            Arc::clone(&substreams),
            cancel.clone(),
            Arc::clone(&closed),
        );

        Self {
            writer_tx,
            substreams,
            active_streams,
            next_sid: AtomicU32::new(1),
            #[cfg(feature = "udp-relay")]
            udp_encoding,
            closed,
            cancel,
            tasks: Mutex::new(vec![writer_task, reader_task]),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    pub(super) fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    pub(super) async fn open_tcp(&self, target: &RouteDest) -> io::Result<(MuxTcpStreamReader, MuxTcpStreamWriter)> {
        if self.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let sid_raw = self.next_sid.fetch_add(1, Ordering::AcqRel);
        let sid = u16::try_from(sid_raw).map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let (rx_tx, rx) = mpsc::channel(MUX_CHANNEL_CAP);
        self.substreams
            .lock()
            .await
            .insert(sid, MuxCoolSubstreamTx::Tcp(rx_tx));
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        let new_frame = MuxFrame {
            session_id: sid,
            status: MuxStatus::New,
            opt: 0,
            target: Some(route_dest_to_mux_target(target, MuxNet::Tcp)),
            endpoints: None,
            payload: None,
        };
        if self.writer_tx.send(MuxWireMsg::plain(new_frame)).await.is_err() {
            self.substreams.lock().await.remove(&sid);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let closer = MuxCoolCloser {
            session_id: sid,
            writer_tx: self.writer_tx.clone(),
            sent: Arc::new(AtomicBool::new(false)),
        };
        let sub_cancel = CancellationToken::new();
        Ok((
            MuxTcpStreamReader::MuxCool {
                rx,
                buf: Vec::new(),
                off: 0,
                cancel: sub_cancel.clone(),
                carrier_cancel: self.cancel.clone(),
                active: Arc::clone(&self.active_streams),
            },
            MuxTcpStreamWriter::MuxCool {
                session_id: sid,
                writer_tx: self.writer_tx.clone(),
                closer,
                cancel: sub_cancel,
                end_at: None,
            },
        ))
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn open_udp_with_mode(
        &self,
        target: &RouteDest,
        allow_multi_target: bool,
    ) -> io::Result<(MuxUdpReader, MuxUdpWriter)> {
        if self.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let sid_raw = self.next_sid.fetch_add(1, Ordering::AcqRel);
        let sid = u16::try_from(sid_raw).map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let (rx_tx, rx) = mpsc::channel(MUX_CHANNEL_CAP);
        self.substreams
            .lock()
            .await
            .insert(sid, MuxCoolSubstreamTx::Udp(rx_tx));
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        let global_id = if self.udp_encoding == Some(VlessUdpEncoding::Native) {
            None
        } else {
            Some(random_non_zero_global_id())
        };
        let mux_target = route_dest_to_mux_target(target, MuxNet::Udp);
        let new_frame = MuxFrame {
            session_id: sid,
            status: MuxStatus::New,
            opt: 0,
            target: Some(mux_target.clone()),
            endpoints: None,
            payload: None,
        };
        if self
            .writer_tx
            .send(MuxWireMsg::with_global_id(new_frame, global_id))
            .await
            .is_err()
        {
            self.substreams.lock().await.remove(&sid);
            self.active_streams.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let closer = MuxCoolCloser {
            session_id: sid,
            writer_tx: self.writer_tx.clone(),
            sent: Arc::new(AtomicBool::new(false)),
        };
        let sub_cancel = CancellationToken::new();
        Ok((
            MuxUdpReader::MuxCool {
                rx,
                default_dest: target.clone(),
                multi_target: allow_multi_target,
                cancel: sub_cancel.clone(),
                carrier_cancel: self.cancel.clone(),
                active: Arc::clone(&self.active_streams),
            },
            MuxUdpWriter::MuxCool {
                session_id: sid,
                target: mux_target,
                multi_target: allow_multi_target,
                global_id,
                writer_tx: self.writer_tx.clone(),
                closer,
                cancel: sub_cancel,
            },
        ))
    }

    pub(super) async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let handles = std::mem::take(&mut *self.tasks.lock().await);
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
    }
}

// ============================================================================
// Client TCP & UDP Sub-stream Owners (`NativeSocksRead` / `NativeStreamingWrite`)
// ============================================================================

pub(crate) enum MuxTcpStreamReader {
    SingMux(tokio::io::ReadHalf<SingMuxClientStream<TrackedMuxStream>>),
    MuxCool {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        off: usize,
        cancel: CancellationToken,
        carrier_cancel: CancellationToken,
        active: Arc<AtomicUsize>,
    },
}

impl Drop for MuxTcpStreamReader {
    fn drop(&mut self) {
        if let Self::MuxCool { active, .. } = self {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl NativeSocksRead for MuxTcpStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match self {
            Self::SingMux(rd) => rd.read(output).await,
            Self::MuxCool {
                rx,
                buf,
                off,
                cancel,
                carrier_cancel,
                ..
            } => {
                if let Some(avail) = buf.get(*off..)
                    && !avail.is_empty()
                {
                    let take = avail.len().min(output.len());
                    if let (Some(dst), Some(src)) = (output.get_mut(..take), avail.get(..take)) {
                        dst.copy_from_slice(src);
                    }
                    *off = off.saturating_add(take);
                    if *off >= buf.len() {
                        *off = 0;
                        buf.clear();
                    }
                    return Ok(take);
                }
                loop {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        () = carrier_cancel.cancelled() => {
                            return Err(io::Error::from(io::ErrorKind::Interrupted));
                        }
                        item = rx.recv() => match item {
                            None => return Ok(0),
                            Some(data) if data.is_empty() => {}
                            Some(data) => {
                                let take = data.len().min(output.len());
                                if let (Some(dst), Some(src)) =
                                    (output.get_mut(..take), data.get(..take))
                                {
                                    dst.copy_from_slice(src);
                                }
                                if take < data.len() {
                                    *buf = data;
                                    *off = take;
                                }
                                return Ok(take);
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) enum MuxTcpStreamWriter {
    SingMux {
        wr: tokio::io::WriteHalf<SingMuxClientStream<TrackedMuxStream>>,
        preferred_write_chunk: Option<usize>,
        end_at: Option<Instant>,
        cancel: CancellationToken,
    },
    MuxCool {
        session_id: u16,
        writer_tx: mpsc::Sender<MuxWireMsg>,
        closer: MuxCoolCloser,
        cancel: CancellationToken,
        end_at: Option<Instant>,
    },
}

impl Drop for MuxTcpStreamWriter {
    fn drop(&mut self) {
        if let Self::MuxCool { closer, .. } = self {
            closer.emit_end();
        }
    }
}

impl NativeSocksWrite for MuxTcpStreamWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        match self {
            Self::SingMux {
                preferred_write_chunk,
                ..
            } => *preferred_write_chunk,
            Self::MuxCool { .. } => None,
        }
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        match self {
            Self::SingMux { wr, cancel, .. } => {
                if cancel.is_cancelled() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                // The mux driver owns and drains each accepted frame, even
                // when no more application data arrives. A per-frame flush
                // here serializes the producer behind the physical socket.
                // Explicit upload completion still waits for flush and FIN.
                wr.write(input).await
            }
            Self::MuxCool {
                session_id,
                writer_tx,
                cancel,
                ..
            } => {
                if cancel.is_cancelled() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                for chunk in input.chunks(MAX_MUX_TCP_CHUNK) {
                    let frame = MuxFrame {
                        session_id: *session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(chunk.to_vec()),
                    };
                    writer_tx
                        .send(MuxWireMsg::plain(frame))
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                }
                Ok(input.len())
            }
        }
    }


    async fn close_session(&mut self) -> io::Result<()> {
        match self {
            Self::SingMux { wr, .. } => wr.shutdown().await,
            Self::MuxCool { closer, .. } => {
                closer.finish_end().await;
                Ok(())
            }
        }
    }

    fn abort_session(&self) {
        match self {
            Self::SingMux { cancel, .. } => cancel.cancel(),
            Self::MuxCool { closer, cancel, .. } => {
                cancel.cancel();
                closer.emit_end();
            }
        }
    }
}

impl NativeStreamingWrite for MuxTcpStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        match self {
            Self::SingMux { wr, end_at, .. } => {
                wr.flush().await?;
                wr.shutdown().await?;
                let at = *end_at.get_or_insert_with(Instant::now);
                Ok(VlessRawUploadEnd::TcpWriteShutdown { at })
            }
            Self::MuxCool { closer, end_at, .. } => {
                closer.finish_end().await;
                let at = *end_at.get_or_insert_with(Instant::now);
                Ok(VlessRawUploadEnd::TcpWriteShutdown { at })
            }
        }
    }
}

pub(crate) struct MuxUploadReady {
    pub(crate) reader: MuxTcpStreamReader,
    pub(crate) writer: MuxTcpStreamWriter,
}

#[cfg(feature = "udp-relay")]
pub(crate) enum MuxUdpReader {
    SingMux {
        rx: mpsc::Receiver<io::Result<(Destination, Vec<u8>)>>,
        multi_target: bool,
        cancel: CancellationToken,
    },
    MuxCool {
        rx: mpsc::Receiver<(Option<MuxTarget>, Vec<u8>)>,
        default_dest: RouteDest,
        multi_target: bool,
        cancel: CancellationToken,
        carrier_cancel: CancellationToken,
        active: Arc<AtomicUsize>,
    },
}

#[cfg(feature = "udp-relay")]
impl Drop for MuxUdpReader {
    fn drop(&mut self) {
        if let Self::MuxCool { active, .. } = self {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[cfg(feature = "udp-relay")]
impl MuxUdpReader {
    pub(crate) const fn supports_multi_target(&self) -> bool {
        match self {
            Self::SingMux { multi_target, .. } | Self::MuxCool { multi_target, .. } => {
                *multi_target
            }
        }
    }

    pub(crate) async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
        match self {
            Self::SingMux { rx, cancel, .. } => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    item = rx.recv() => match item {
                        Some(Ok((_src, pkt))) => Ok(pkt),
                        Some(Err(err)) => Err(err.into()),
                        None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    }
                }
            }
            Self::MuxCool {
                rx,
                cancel,
                carrier_cancel,
                ..
            } => {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    () = carrier_cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    item = rx.recv() => match item {
                        Some((_target, pkt)) => Ok(pkt),
                        None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    }
                }
            }
        }
    }

    pub(crate) async fn recv_with_addr(&mut self) -> Result<(RouteDest, Vec<u8>), UdpDispatchError> {
        match self {
            Self::SingMux {
                rx,
                multi_target,
                cancel,
            } => {
                if !*multi_target {
                    return Err(UdpDispatchError::Unsupported);
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    item = rx.recv() => match item {
                        Some(Ok((src, pkt))) => {
                            let route_src =
                                vless_dest_to_route_udp(&src).map_err(|_| UdpDispatchError::Wire)?;
                            Ok((route_src, pkt))
                        }
                        Some(Err(err)) => Err(err.into()),
                        None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    }
                }
            }
            Self::MuxCool {
                rx,
                default_dest,
                multi_target,
                cancel,
                carrier_cancel,
                ..
            } => {
                if !*multi_target {
                    return Err(UdpDispatchError::Unsupported);
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    () = carrier_cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    item = rx.recv() => match item {
                        Some((target, pkt)) => {
                            let route_src = match target {
                                Some(t) => mux_target_to_route_udp(&t).map_err(|_| UdpDispatchError::Wire)?,
                                None => default_dest.clone(),
                            };
                            Ok((route_src, pkt))
                        }
                        None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    }
                }
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
pub(crate) enum MuxUdpWriter {
    SingMux {
        tx: mpsc::Sender<(Destination, Vec<u8>)>,
        target: Destination,
        multi_target: bool,
        cancel: CancellationToken,
        driver: Option<JoinHandle<()>>,
    },
    MuxCool {
        session_id: u16,
        target: MuxTarget,
        multi_target: bool,
        global_id: Option<[u8; 8]>,
        writer_tx: mpsc::Sender<MuxWireMsg>,
        closer: MuxCoolCloser,
        cancel: CancellationToken,
    },
}

#[cfg(feature = "udp-relay")]
impl Drop for MuxUdpWriter {
    fn drop(&mut self) {
        match self {
            Self::SingMux { cancel, driver, .. } => {
                cancel.cancel();
                if let Some(h) = driver.take() {
                    h.abort();
                }
            }
            Self::MuxCool { closer, .. } => closer.emit_end(),
        }
    }
}

#[cfg(feature = "udp-relay")]
impl MuxUdpWriter {
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_MUX_UDP_PAYLOAD {
            return Err(UdpDispatchError::Wire);
        }
        match self {
            Self::SingMux { tx, target, cancel, .. } => {
                if cancel.is_cancelled() {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
                }
                tx.send((target.clone(), payload.to_vec()))
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
            }
            Self::MuxCool {
                session_id,
                target,
                global_id,
                writer_tx,
                cancel,
                ..
            } => {
                if cancel.is_cancelled() {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
                }
                writer_tx
                    .send(MuxWireMsg::with_global_id(
                        MuxFrame {
                            session_id: *session_id,
                            status: MuxStatus::Keep,
                            opt: MUX_OPT_DATA,
                            target: Some(target.clone()),
                            endpoints: None,
                            payload: Some(payload.to_vec()),
                        },
                        *global_id,
                    ))
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
            }
        }
    }

    pub(crate) async fn send_to(
        &mut self,
        dest: &RouteDest,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_MUX_UDP_PAYLOAD {
            return Err(UdpDispatchError::Wire);
        }
        match self {
            Self::SingMux {
                tx,
                multi_target,
                cancel,
                ..
            } => {
                if !*multi_target {
                    return Err(UdpDispatchError::Unsupported);
                }
                if cancel.is_cancelled() {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
                }
                tx.send((route_dest_to_vless(dest), payload.to_vec()))
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
            }
            Self::MuxCool {
                session_id,
                multi_target,
                global_id,
                writer_tx,
                cancel,
                ..
            } => {
                if !*multi_target {
                    return Err(UdpDispatchError::Unsupported);
                }
                if cancel.is_cancelled() {
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
                }
                writer_tx
                    .send(MuxWireMsg::with_global_id(
                        MuxFrame {
                            session_id: *session_id,
                            status: MuxStatus::Keep,
                            opt: MUX_OPT_DATA,
                            target: Some(route_dest_to_mux_target(dest, MuxNet::Udp)),
                            endpoints: None,
                            payload: Some(payload.to_vec()),
                        },
                        *global_id,
                    ))
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
            }
        }
    }

    pub(crate) async fn close(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::SingMux { cancel, driver, .. } => {
                cancel.cancel();
                if let Some(h) = driver.take() {
                    let _ = h.await;
                }
                Ok(())
            }
            Self::MuxCool { closer, .. } => {
                closer.finish_end().await;
                Ok(())
            }
        }
    }
}
