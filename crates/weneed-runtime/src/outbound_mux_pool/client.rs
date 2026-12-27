// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::sing_mux::{SingMuxClientStream, TrackedMuxStream};
use crate::native_socks_transport::StreamUploadEnd;
#[cfg(feature = "udp-relay")]
use crate::vless_reverse::MAX_MUX_UDP_PAYLOAD;
use crate::vless_reverse::{
    MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxNet, MuxStatus, MuxTarget,
};
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::UdpDispatchError;

use super::{
    MUX_CHANNEL_CAP, MUX_COOL_HARD_SESSION_CAP, MUX_WRITER_CAP, MuxWireMsg,
    route_dest_to_mux_target,
};
#[cfg(feature = "udp-relay")]
use super::{
    mux_target_to_route_udp, random_non_zero_global_id, route_dest_to_vless,
    vless_dest_to_route_udp,
};

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod close_tests;
#[cfg(feature = "udp-relay")]
mod datagram_writer;
#[cfg(all(test, feature = "udp-relay"))]
mod empty_packets;
mod reply_drain;
mod substreams;
mod workers;

use substreams::{MuxCoolCloser, StreamLease, Substreams};

#[derive(Clone)]
pub(super) enum MuxCoolSubstreamTx {
    Tcp(mpsc::Sender<Vec<u8>>),
    #[cfg(feature = "udp-relay")]
    Udp {
        sender: mpsc::Sender<(Option<MuxTarget>, Vec<u8>)>,
        cancel: CancellationToken,
    },
}

// TCP and control frames do not allocate a receipt or wait for the wire.
// Keep the optional datagram completion on the local queue only.
pub(super) struct QueuedFrame {
    message: MuxWireMsg,
    #[cfg(feature = "udp-relay")]
    completion: Option<super::datagram::Completion>,
}

impl From<MuxWireMsg> for QueuedFrame {
    fn from(message: MuxWireMsg) -> Self {
        Self {
            message,
            #[cfg(feature = "udp-relay")]
            completion: None,
        }
    }
}

pub(crate) struct MuxCoolClientSession {
    pub(super) writer_tx: mpsc::Sender<QueuedFrame>,
    pub(super) substreams: Arc<Substreams>,
    join_failed: AtomicBool,
    aborting: AtomicBool,
    pub(super) next_sid: AtomicU32,
    #[cfg(feature = "udp-relay")]
    pub(super) udp_encoding: Option<VlessUdpEncoding>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    pub(super) tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for MuxCoolClientSession {
    fn drop(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.get_mut() {
            task.abort();
        }
    }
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
        let (writer_tx, writer_rx) = mpsc::channel(MUX_WRITER_CAP);
        let max_ids = usize::try_from(MUX_COOL_HARD_SESSION_CAP).unwrap_or(1024);
        let (control, commands) = mpsc::channel(2 * max_ids + 1);
        let substreams = Arc::new(Substreams::new(control, cancel.clone()));
        let closed = Arc::new(AtomicBool::new(false));
        let writer_task = workers::writer(
            wr,
            writer_rx,
            commands,
            Arc::clone(&substreams),
            cancel.clone(),
            Arc::clone(&closed),
        );
        let reader_task = workers::reader(
            rd,
            Arc::clone(&substreams),
            cancel.clone(),
            Arc::clone(&closed),
        );

        Self {
            writer_tx,
            substreams,
            join_failed: AtomicBool::new(false),
            aborting: AtomicBool::new(false),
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
        self.substreams.count()
    }

    pub(super) async fn wait_until_idle(&self) {
        self.substreams.wait_idle().await;
    }

    pub(super) async fn drain_writer(&self) {
        self.substreams.drain_writer().await;
    }

    pub(super) fn seal_replies(&self) {
        // Publication is closed and the last stream lease has left.
        self.substreams.replies.seal(self.next_sid.load(Ordering::Acquire));
    }

    pub(super) async fn finish_replies(&self) -> Result<(), io::ErrorKind> {
        self.substreams.replies.wait().await
    }

    async fn publish(
        &self,
        target: MuxTarget,
        global_id: Option<[u8; 8]>,
        inbox: MuxCoolSubstreamTx,
    ) -> io::Result<(u16, Arc<StreamLease>, MuxCoolCloser)> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let (permit, mut entries) = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(io::ErrorKind::BrokenPipe.into()),
            ready = async {
                let permit = self.writer_tx.reserve().await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                Ok::<_,io::ErrorKind>((permit, self.substreams.lock().await))
            } => ready?,
        };
        if self.is_closed() || self.writer_tx.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }

        // No suspension from SID assignment through publication. Both TCP
        // and UDP release an uncommitted permit on every cancellation path.
        let raw = self.next_sid.load(Ordering::Relaxed);
        if raw == 0 || raw > MUX_COOL_HARD_SESSION_CAP {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let id = u16::try_from(raw).map_err(|_| io::ErrorKind::WouldBlock)?;
        let slot = match entries.entry(id) {
            std::collections::hash_map::Entry::Vacant(slot) => slot,
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
        };
        let msg = MuxWireMsg {
            frame: MuxFrame {
                session_id: id,
                status: MuxStatus::New,
                opt: 0,
                target: Some(target),
                endpoints: None,
                payload: None,
            },
            global_id,
        };
        let lease = self.substreams.lease(id);
        let closer = MuxCoolCloser::new(
            id,
            self.writer_tx.clone(),
            self.cancel.clone(),
            Arc::clone(&lease),
        );
        slot.insert(inbox);
        self.next_sid.store(raw + 1, Ordering::Release);
        permit.send(msg.into());
        Ok((id, lease, closer))
    }

    pub(super) async fn open_tcp(
        &self,
        target: &RouteDest,
    ) -> io::Result<(MuxTcpStreamReader, MuxTcpStreamWriter)> {
        let (rx_tx, rx) = mpsc::channel(MUX_CHANNEL_CAP);
        let (sid, lease, closer) = self
            .publish(
                route_dest_to_mux_target(target, MuxNet::Tcp),
                None,
                MuxCoolSubstreamTx::Tcp(rx_tx),
            )
            .await?;
        let sub_cancel = CancellationToken::new();
        Ok((
            MuxTcpStreamReader::MuxCool {
                rx,
                buf: Vec::new(),
                off: 0,
                cancel: sub_cancel.clone(),
                carrier_cancel: self.cancel.clone(),
                _lease: Some(lease),
            },
            MuxTcpStreamWriter::MuxCool {
                session_id: sid,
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
        let (rx_tx, rx) = mpsc::channel(MUX_CHANNEL_CAP);
        let global_id = if self.udp_encoding == Some(VlessUdpEncoding::Native) {
            None
        } else {
            Some(random_non_zero_global_id())
        };
        let mux_target = route_dest_to_mux_target(target, MuxNet::Udp);
        let sub_cancel = CancellationToken::new();
        let (sid, lease, closer) = self
            .publish(
                mux_target.clone(),
                global_id,
                MuxCoolSubstreamTx::Udp {
                    sender: rx_tx,
                    cancel: sub_cancel.clone(),
                },
            )
            .await?;
        Ok((
            MuxUdpReader::MuxCool {
                rx,
                default_dest: target.clone(),
                multi_target: allow_multi_target,
                cancel: sub_cancel.clone(),
                carrier_cancel: self.cancel.clone(),
                _lease: Some(lease),
            },
            MuxUdpWriter::MuxCool {
                session_id: sid,
                target: mux_target,
                multi_target: allow_multi_target,
                global_id,
                closer,
                cancel: sub_cancel,
            },
        ))
    }

    pub(super) async fn shutdown_bounded(&self, deadline: Instant) -> bool {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let limit = tokio::time::Instant::from_std(deadline);
        let Ok(mut tasks) = tokio::time::timeout_at(limit, self.tasks.lock()).await else {
            return false;
        };
        while let Some(task) = tasks.last_mut() {
            match tokio::time::timeout_at(limit, task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if !error.is_cancelled() || !self.aborting.load(Ordering::Acquire) {
                        self.join_failed.store(true, Ordering::Release);
                    }
                }
                Err(_) => {
                    self.aborting.store(true, Ordering::Release);
                    for unfinished in tasks.iter() {
                        unfinished.abort();
                    }
                    return false;
                }
            }
            tasks.pop();
        }
        let Ok(mut entries) = tokio::time::timeout_at(limit, self.substreams.lock()).await else {
            return false;
        };
        entries.clear();
        !self.join_failed.load(Ordering::Acquire)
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
        _lease: Option<Arc<StreamLease>>,
    },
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
                closer,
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
                    closer.send(MuxWireMsg::plain(frame), cancel).await?;
                }
                Ok(input.len())
            }
        }
    }

    async fn close_session(&mut self) -> io::Result<()> {
        match self {
            Self::SingMux { wr, .. } => wr.shutdown().await,
            Self::MuxCool { closer, .. } => {
                closer.finish_end().await?;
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
    type EndObservation = StreamUploadEnd;

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        match self {
            Self::SingMux { wr, end_at, .. } => {
                wr.flush().await?;
                wr.shutdown().await?;
                let at = *end_at.get_or_insert_with(Instant::now);
                Ok(StreamUploadEnd::TcpWriteShutdown { at })
            }
            Self::MuxCool { closer, end_at, .. } => {
                closer.finish_end().await?;
                let at = *end_at.get_or_insert_with(Instant::now);
                Ok(StreamUploadEnd::TcpWriteShutdown { at })
            }
        }
    }
}

impl crate::native_socks_transport::CaptureNativeWrite<MuxTcpStreamWriter>
    for crate::socks_raw_async_session::AsyncRawSocksSessionReport
{
    fn capture_write(&mut self, _: &MuxTcpStreamWriter, _: Instant) -> Option<Instant> {
        // The parent connection's first write is not this substream's submission.
        None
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
        _lease: Option<Arc<StreamLease>>,
    },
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

    pub(crate) async fn recv_with_addr(
        &mut self,
    ) -> Result<(RouteDest, Vec<u8>), UdpDispatchError> {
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
        tx: mpsc::Sender<super::datagram::Datagram>,
        target: Destination,
        multi_target: bool,
        cancel: CancellationToken,
        carrier: CancellationToken,
        done: Option<tokio::sync::oneshot::Receiver<Result<(), io::ErrorKind>>>,
    },
    MuxCool {
        session_id: u16,
        target: MuxTarget,
        multi_target: bool,
        global_id: Option<[u8; 8]>,
        closer: MuxCoolCloser,
        cancel: CancellationToken,
    },
}

#[cfg(feature = "udp-relay")]
impl Drop for MuxUdpWriter {
    fn drop(&mut self) {
        match self {
            Self::SingMux { cancel, .. } => cancel.cancel(),
            Self::MuxCool { closer, .. } => closer.emit_end(),
        }
    }
}

#[cfg(feature = "udp-relay")]
impl MuxUdpWriter {
    pub(crate) async fn close(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::SingMux {
                cancel,
                done,
                carrier,
                ..
            } => {
                let abandoned = cancel.is_cancelled();
                cancel.cancel();
                if let Some(receiver) = done.as_mut() {
                    let Ok(result) = tokio::time::timeout(super::MUX_DRAIN_LIMIT, receiver).await
                    else {
                        if abandoned {
                            carrier.cancel();
                        }
                        return Err(UdpDispatchError::Io(io::ErrorKind::TimedOut));
                    };
                    *done = None;
                    result
                        .map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))?
                        .map_err(UdpDispatchError::Io)?;
                }
                Ok(())
            }
            Self::MuxCool { closer, cancel, .. } => {
                if cancel.is_cancelled() {
                    closer.emit_end();
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
                }
                let Ok(result) =
                    tokio::time::timeout(super::MUX_DRAIN_LIMIT, closer.finish_end()).await
                else {
                    cancel.cancel();
                    closer.emit_end();
                    return Err(UdpDispatchError::Io(io::ErrorKind::TimedOut));
                };
                result.map_err(UdpDispatchError::from)
            }
        }
    }
}
