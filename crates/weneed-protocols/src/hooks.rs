// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow runtime seams connecting `weneed-protocols` to orchestrator services
//! remaining in `weneed-runtime` (`outbound_mux_pool`, `proxy_outbound`,
//! `happy_eyeballs`, `unix_outbound`, `transparent_inbound`).

use std::any::Any;
use std::future::Future;
use std::io;
#[cfg(feature = "experimental-vless-raw-async")]
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
#[cfg(feature = "experimental-vless-raw-async")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "experimental-vless-raw-async")]
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
#[cfg(feature = "experimental-vless-raw-async")]
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(feature = "experimental-vless-raw-async")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{
    NativeAccountControl, NativeOutboundMultiplexPlan, VlessUdpEncoding,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_routing_core::InboundIdentity;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_vision_core::RawBypassCapability;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::connection_budget::{ConnectionPermit, CoreResourceBudgets, StreamBudget};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::stats_hooks::DynStatsCollector;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::vision_transforms::{
    VisionDownlink, VisionUplink, vision_direction_transforms_with_capability,
    vision_direction_transforms_with_options,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::{PathLease, PlatformNetwork, PlatformNetworkPurpose, ResolverScope};

#[cfg(feature = "experimental-vless-raw-async")]
use crate::native_socks_transport::{
    NativeFuture, NativeTcpDispatcher, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::socks_async_session::{
    AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::vless_raw_state::{RawRegistry, VlessRawFailure};
#[cfg(feature = "tun-tcp")]
use crate::udp_hooks::TunUdpDispatcher;

#[cfg(feature = "experimental-vless-raw-async")]
const MAX_MUX_TCP_CHUNK: usize = 32 * 1024;

// =========================================================================
// 1. Boxed Async Stream & External `RawUploadReady` Seam (`Proxy` / `Mux`)
// =========================================================================

/// Object-safe bidirectional async I/O stream for crossing crate hook seams.
pub trait BoxedAsyncIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> BoxedAsyncIo for T {}

/// `Sync` variant of [`BoxedAsyncIo`] for outer carrier streams passed into `&self` H1/H2 servers.
pub trait BoxedSyncAsyncIo: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> BoxedSyncAsyncIo for T {}

/// Object-safe async reader for `RawUploadReady::External` outbounds.
#[cfg(feature = "experimental-vless-raw-async")]
pub trait DynNativeRead: Send + 'static {
    fn read_boxed<'a>(&'a mut self, output: &'a mut [u8]) -> NativeFuture<'a, io::Result<usize>>;
}

/// Object-safe async writer for `RawUploadReady::External` outbounds.
#[cfg(feature = "experimental-vless-raw-async")]
pub trait DynNativeWrite: Send + 'static {
    fn session_id(&self) -> Option<&str>;
    fn write_boxed<'a>(&'a mut self, input: &'a [u8]) -> NativeFuture<'a, io::Result<usize>>;
    fn close_session_boxed(&mut self) -> NativeFuture<'_, io::Result<()>>;
    fn abort_session(&self);
    fn finish_upload_boxed(&mut self) -> NativeFuture<'_, io::Result<VlessRawUploadEnd>>;
}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct BoxedNativeRead(pub Box<dyn DynNativeRead>);

#[cfg(feature = "experimental-vless-raw-async")]
impl NativeSocksRead for BoxedNativeRead {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.0.read_boxed(output).await
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct BoxedNativeWrite(pub Box<dyn DynNativeWrite>);

#[cfg(feature = "experimental-vless-raw-async")]
impl NativeSocksWrite for BoxedNativeWrite {
    fn session_id(&self) -> Option<&str> {
        self.0.session_id()
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.0.write_boxed(input).await
    }


    async fn close_session(&mut self) -> io::Result<()> {
        self.0.close_session_boxed().await
    }

    fn abort_session(&self) {
        self.0.abort_session();
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl NativeStreamingWrite for BoxedNativeWrite {
    type EndObservation = VlessRawUploadEnd;

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        self.0.finish_upload_boxed().await
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl crate::native_socks_transport::CaptureNativeWrite<BoxedNativeWrite>
    for AsyncRawSocksSessionReport
{
    fn capture_write(
        &mut self,
        _writer: &BoxedNativeWrite,
        _admitted_at: Instant,
    ) -> Option<Instant> {
        None
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl crate::native_socks_transport::StreamingRelayReport<BoxedNativeWrite>
    for AsyncRawSocksSessionReport
{
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}

/// Object-safe upload-ready outbound stream owned by `weneed-runtime` (`Proxy`, `Mux`)
/// and carried transparently inside `RawUploadReady::External`.
#[cfg(feature = "experimental-vless-raw-async")]
pub trait ExternalUploadReady: Send + 'static {
    fn session_id(&self) -> Option<&str> {
        None
    }
    fn network_lease_id(&self) -> Option<u64> {
        None
    }
    fn transfer<'a>(
        &'a mut self,
        operation: crate::socks_raw_async_session::StreamOperation<'a>,
    ) -> NativeFuture<'a, io::Result<usize>>;
    fn into_split_boxed(self: Box<Self>) -> (BoxedNativeRead, BoxedNativeWrite);
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
    fn abort_session(&self);
}

// =========================================================================
// 2. Shared Mux Utility Wrappers (`MuxRegistryGuard`, `NullMuxObserver`,
//    `NonSpinningMuxIo`, `VisionMuxCarrierIo`, `InboundMuxDispatchContext`)
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
static NEXT_MUX_REGISTRY_ID: AtomicUsize = AtomicUsize::new(1);

#[cfg(feature = "experimental-vless-raw-async")]
pub struct MuxRegistryGuard {
    registry: Arc<RawRegistry>,
    pub id: usize,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl MuxRegistryGuard {
    #[must_use]
    pub fn register(registry: &Arc<RawRegistry>) -> Self {
        const MUX_REGISTRY_BIT: usize = 1usize << (usize::BITS - 2);
        const SEQ_MASK: usize = !(3usize << (usize::BITS - 2));
        let seq = NEXT_MUX_REGISTRY_ID.fetch_add(1, Ordering::Relaxed);
        let id = MUX_REGISTRY_BIT | (seq & SEQ_MASK);
        registry.insert(id);
        Self {
            registry: Arc::clone(registry),
            id,
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Drop for MuxRegistryGuard {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct NullMuxObserver;

#[cfg(feature = "experimental-vless-raw-async")]
impl AsyncSocksSessionObserver for NullMuxObserver {
    fn core_session_id(&self) -> Option<usize> {
        None
    }

    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

fn remap_mux_interrupted(err: io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::Interrupted {
        io::Error::new(io::ErrorKind::ConnectionAborted, err)
    } else {
        err
    }
}

/// Wraps an `AsyncRead`/`AsyncWrite` carrier so `io::ErrorKind::Interrupted` maps to
/// `ConnectionAborted` instead of spinning tokio's read/write loops.
pub struct NonSpinningMuxIo<IO>(pub IO);

impl<IO: AsyncRead + Unpin> AsyncRead for NonSpinningMuxIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_read(cx, buf)
            .map_err(remap_mux_interrupted)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for NonSpinningMuxIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0)
            .poll_write(cx, buf)
            .map_err(remap_mux_interrupted)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_flush(cx)
            .map_err(remap_mux_interrupted)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_shutdown(cx)
            .map_err(remap_mux_interrupted)
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
type DynVisionReader = Box<dyn AsyncRead + Unpin + Send>;
#[cfg(feature = "experimental-vless-raw-async")]
type DynVisionWriter = Box<dyn AsyncWrite + Unpin + Send>;

#[cfg(feature = "experimental-vless-raw-async")]
type VisionReadState = (
    DynVisionReader,
    VisionUplink,
    Vec<u8>,
    bool,
    Option<crate::reality_direct::RealityDirectControl>,
    Option<crate::encryption_direct::EncryptionDirectControl>,
);

#[cfg(feature = "experimental-vless-raw-async")]
type VisionWriteState = (
    DynVisionWriter,
    VisionDownlink,
    Option<crate::reality_direct::RealityDirectControl>,
    Option<crate::encryption_direct::EncryptionDirectControl>,
);

#[cfg(feature = "experimental-vless-raw-async")]
type VisionReadFut = Pin<Box<dyn Future<Output = (VisionReadState, io::Result<Vec<u8>>)> + Send>>;
#[cfg(feature = "experimental-vless-raw-async")]
type VisionWriteFut = Pin<Box<dyn Future<Output = (VisionWriteState, io::Result<usize>)> + Send>>;
#[cfg(feature = "experimental-vless-raw-async")]
type VisionShutdownFut = Pin<Box<dyn Future<Output = (DynVisionWriter, io::Result<()>)> + Send>>;

#[cfg(feature = "experimental-vless-raw-async")]
pub struct VisionMuxCarrierIo {
    read_state: Option<VisionReadState>,
    read_fut: Option<VisionReadFut>,
    prefix: Vec<u8>,
    out_buf: Vec<u8>,
    out_off: usize,
    read_eof: bool,
    allow_direct: bool,
    write_state: Option<VisionWriteState>,
    write_fut: Option<VisionWriteFut>,
    shutdown_fut: Option<VisionShutdownFut>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl VisionMuxCarrierIo {
    #[must_use]
    pub fn new<R, W>(reader: R, writer: W, prefix: Vec<u8>, user_id: [u8; 16]) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (uplink, downlink) =
            vision_direction_transforms_with_capability(user_id, RawBypassCapability::Unavailable);
        Self {
            read_state: Some((Box::new(reader), uplink, vec![0u8; 16 * 1024], false, None, None)),
            read_fut: None,
            prefix,
            out_buf: Vec::new(),
            out_off: 0,
            read_eof: false,
            allow_direct: false,
            write_state: Some((Box::new(writer), downlink, None, None)),
            write_fut: None,
            shutdown_fut: None,
        }
    }

    #[must_use]
    pub fn new_trojan_tcp<R, W>(
        reader: R,
        writer: W,
        prefix: Vec<u8>,
        sync_marker: [u8; 16],
        padding: weneed_vision_core::PaddingParameters,
        reality_direct: Option<crate::reality_direct::RealityDirectControl>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let allow_direct = reality_direct.is_some();
        let capability = if allow_direct {
            RawBypassCapability::BufferedCopy
        } else {
            RawBypassCapability::Unavailable
        };
        let (uplink, downlink) = vision_direction_transforms_with_options(
            sync_marker,
            capability,
            padding,
            true,
        );
        Self {
            read_state: Some((
                Box::new(reader),
                uplink,
                vec![0u8; 16 * 1024],
                false,
                reality_direct.clone(),
                None,
            )),
            read_fut: None,
            prefix,
            out_buf: Vec::new(),
            out_off: 0,
            read_eof: false,
            allow_direct,
            write_state: Some((Box::new(writer), downlink, reality_direct, None)),
            write_fut: None,
            shutdown_fut: None,
        }
    }

    #[must_use]
    pub fn new_trojan_xudp<R, W>(
        reader: R,
        writer: W,
        prefix: Vec<u8>,
        sync_marker: [u8; 16],
        padding: weneed_vision_core::PaddingParameters,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (uplink, downlink) = vision_direction_transforms_with_options(
            sync_marker,
            RawBypassCapability::Unavailable,
            padding,
            true,
        );
        Self {
            read_state: Some((Box::new(reader), uplink, vec![0u8; 16 * 1024], false, None, None)),
            read_fut: None,
            prefix,
            out_buf: Vec::new(),
            out_off: 0,
            read_eof: false,
            allow_direct: false,
            write_state: Some((Box::new(writer), downlink, None, None)),
            write_fut: None,
            shutdown_fut: None,
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Public Vision TCP mux constructor wires reader, writer, prefix, UUID, padding, and direct-bypass controls"
    )]
    #[must_use]
    pub fn new_vless_tcp<R, W>(
        reader: R,
        writer: W,
        prefix: Vec<u8>,
        user_id: [u8; 16],
        padding: weneed_vision_core::PaddingParameters,
        reality_direct: Option<crate::reality_direct::RealityDirectControl>,
        encryption_direct: Option<crate::encryption_direct::EncryptionDirectControl>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let allow_direct = reality_direct.is_some() || encryption_direct.is_some();
        let capability = if allow_direct {
            RawBypassCapability::BufferedCopy
        } else {
            RawBypassCapability::Unavailable
        };
        let (uplink, downlink) = vision_direction_transforms_with_options(
            user_id,
            capability,
            padding,
            false,
        );
        Self {
            read_state: Some((
                Box::new(reader),
                uplink,
                vec![0u8; 16 * 1024],
                false,
                reality_direct.clone(),
                encryption_direct.clone(),
            )),
            read_fut: None,
            prefix,
            out_buf: Vec::new(),
            out_off: 0,
            read_eof: false,
            allow_direct,
            write_state: Some((Box::new(writer), downlink, reality_direct, encryption_direct)),
            write_fut: None,
            shutdown_fut: None,
        }
    }

    #[must_use]
    pub fn new_vless_xudp<R, W>(
        reader: R,
        writer: W,
        prefix: Vec<u8>,
        user_id: [u8; 16],
        padding: weneed_vision_core::PaddingParameters,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (uplink, downlink) = vision_direction_transforms_with_options(
            user_id,
            RawBypassCapability::Unavailable,
            padding,
            false,
        );
        Self {
            read_state: Some((Box::new(reader), uplink, vec![0u8; 16 * 1024], false, None, None)),
            read_fut: None,
            prefix,
            out_buf: Vec::new(),
            out_off: 0,
            read_eof: false,
            allow_direct: false,
            write_state: Some((Box::new(writer), downlink, None, None)),
            write_fut: None,
            shutdown_fut: None,
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl AsyncRead for VisionMuxCarrierIo {
    #[allow(
        clippy::too_many_lines,
        reason = "AsyncRead state machine keeps buffered drain, Vision direct-bypass handoff, and inner reader polling contiguous"
    )]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let allow_direct = self.allow_direct;
        loop {
            if let Some(avail) = self.out_buf.get(self.out_off..)
                && !avail.is_empty()
            {
                let take = avail.len().min(buf.remaining());
                if let Some(chunk) = avail.get(..take) {
                    buf.put_slice(chunk);
                }
                self.out_off += take;
                if self.out_off >= self.out_buf.len() {
                    self.out_off = 0;
                    self.out_buf.clear();
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(fut) = self.read_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((state, res)) => {
                        self.read_fut = None;
                        self.read_state = Some(state);
                        match res {
                            Ok(chunk) if chunk.is_empty() => {
                                self.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            Ok(chunk) => {
                                self.out_buf = chunk;
                                self.out_off = 0;
                            }
                            Err(err) => {
                                self.read_eof = true;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                }
            } else if let Some((
                mut reader,
                mut uplink,
                mut fill,
                mut eof,
                reality_direct,
                encryption_direct,
            )) = self.read_state.take()
            {
                let mut initial_prefix = std::mem::take(&mut self.prefix);
                let fut: VisionReadFut = Box::pin(async move {
                    let result = loop {
                        if !uplink.output().is_empty() {
                            if !allow_direct && uplink.is_direct() {
                                break Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Vision direct bypass forbidden on Mux",
                                ));
                            }
                            let chunk = uplink.output().to_vec();
                            if let Err(err) = uplink.consume(chunk.len()) {
                                break Err(io::Error::other(err));
                            }
                            if uplink.take_direct_transition() {
                                if let Some(ctrl) = &reality_direct {
                                    ctrl.request_read();
                                }
                                if let Some(ctrl) = &encryption_direct {
                                    ctrl.request_read();
                                }
                            }
                            break Ok(chunk);
                        }
                        if uplink.take_direct_transition() {
                            if let Some(ctrl) = &reality_direct {
                                ctrl.request_read();
                            }
                            if let Some(ctrl) = &encryption_direct {
                                ctrl.request_read();
                            }
                        }
                        if eof {
                            break Ok(Vec::new());
                        }
                        if !initial_prefix.is_empty() {
                            let p = std::mem::take(&mut initial_prefix);
                            if let Err(err) = uplink.push(&p) {
                                break Err(io::Error::other(err));
                            }
                            continue;
                        }
                        match reader.read(&mut fill).await {
                            Ok(0) => {
                                eof = true;
                                if let Err(err) = uplink.finish() {
                                    break Err(io::Error::other(err));
                                }
                            }
                            Ok(n) => {
                                let Some(slice) = fill.get(..n) else {
                                    break Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "Vision reader returned out-of-bounds byte count",
                                    ));
                                };
                                if let Err(err) = uplink.push(slice) {
                                    break Err(io::Error::other(err));
                                }
                            }
                            Err(err) => break Err(err),
                        }
                    };
                    (
                        (
                            reader,
                            uplink,
                            fill,
                            eof,
                            reality_direct,
                            encryption_direct,
                        ),
                        result,
                    )
                });
                self.read_fut = Some(fut);
            } else {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl AsyncWrite for VisionMuxCarrierIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let allow_direct = self.allow_direct;
        if let Some(fut) = self.write_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((state, res)) => {
                    self.write_fut = None;
                    self.write_state = Some(state);
                    return Poll::Ready(res);
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some((mut writer, mut downlink, reality_direct, encryption_direct)) =
            self.write_state.take()
        else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let take = buf.len().min(MAX_MUX_TCP_CHUNK);
        let slice = buf.get(..take).unwrap_or(buf).to_vec();
        let fut: VisionWriteFut = Box::pin(async move {
            let res: io::Result<usize> = async {
                downlink.start(&slice).map_err(io::Error::other)?;
                while !downlink.is_idle() {
                    if !allow_direct && downlink.is_direct() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vision direct bypass forbidden on Mux",
                        ));
                    }
                    let chunk = downlink.output().to_vec();
                    if !chunk.is_empty() {
                        writer.write_all(&chunk).await?;
                    }
                    downlink.consume(chunk.len()).map_err(io::Error::other)?;
                    if downlink.take_direct_transition() {
                        if let Some(ctrl) = &reality_direct {
                            ctrl.request_write();
                        }
                        if let Some(ctrl) = &encryption_direct {
                            ctrl.request_write();
                        }
                        writer.flush().await?;
                    }
                }
                if !allow_direct && downlink.is_direct() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vision direct bypass forbidden on Mux",
                    ));
                }
                writer.flush().await?;
                Ok(slice.len())
            }
            .await;
            ((writer, downlink, reality_direct, encryption_direct), res)
        });
        let fut = self.write_fut.insert(fut);
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((state, res)) => {
                self.write_fut = None;
                self.write_state = Some(state);
                Poll::Ready(res)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = self.write_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((state, res)) => {
                    self.write_fut = None;
                    self.write_state = Some(state);
                    res?;
                }
            }
        }
        if let Some((writer, _, _, _)) = self.write_state.as_mut() {
            Pin::new(&mut **writer).poll_flush(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = self.shutdown_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready((writer, res)) => {
                    self.shutdown_fut = None;
                    drop(writer);
                    Poll::Ready(res)
                }
            };
        }
        if let Some(fut) = self.write_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((state, res)) => {
                    self.write_fut = None;
                    self.write_state = Some(state);
                    res?;
                }
            }
        }
        let Some((mut writer, _, _, _)) = self.write_state.take() else {
            return Poll::Ready(Ok(()));
        };
        let fut: VisionShutdownFut = Box::pin(async move {
            let r = writer.shutdown().await;
            (writer, r)
        });
        let fut = self.shutdown_fut.insert(fut);
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((writer, res)) => {
                self.shutdown_fut = None;
                drop(writer);
                Poll::Ready(res)
            }
        }
    }
}

// =========================================================================
// 3. Outbound/Inbound Mux Hooks (`outbound_mux_pool` remains in `weneed-runtime`)
// =========================================================================

/// Type-erased handle to `weneed-runtime::outbound_mux_pool::OutboundMuxPool`.
pub trait OutboundMuxPoolHandle: Send + Sync + 'static {
    fn only_tcp(&self) -> bool;
    fn as_any(&self) -> &(dyn Any + Send + Sync);
    fn as_any_arc(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn Any + Send + Sync>;
    #[cfg(feature = "experimental-vless-raw-async")]
    fn open_tcp<'a>(
        &'a self,
        target: &'a weneed_routing_core::Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>>;
}

/// Type-erased handle to `weneed-runtime::outbound_mux_pool::XudpMigrationTable`.
pub trait XudpMigrationTableHandle: Send + Sync + 'static {
    fn as_any(&self) -> &(dyn Any + Send + Sync);
    fn shutdown_boxed<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Fallback empty XUDP migration table when runtime mux hooks are not registered.
#[derive(Default)]
pub struct NoopXudpMigrationTable;

impl XudpMigrationTableHandle for NoopXudpMigrationTable {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn shutdown_boxed<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Public inbound mux dispatch context exposes orthogonal UDP, TCP relay, Vision, and Trojan protocol flags"
)]
pub struct InboundMuxDispatchContext {
    pub inbound_tag: Box<str>,
    pub identity: Arc<InboundIdentity>,
    pub peer_addr: Option<SocketAddr>,
    pub local_addr: SocketAddr,
    pub allow_udp: bool,
    pub tcp_relay: bool,
    pub udp_relay: bool,
    pub udp_nat: weneed_config_adapter::NativeTunUdpNatPlan,
    pub is_vision: bool,
    pub is_trojan: bool,
    pub account_id: Option<Box<str>>,
    pub principal: weneed_routing_core::InboundPrincipal,
    pub account_control: Option<NativeAccountControl>,
    pub account_user_id: [u8; 16],
    pub dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    pub registry: Arc<RawRegistry>,
    #[cfg(feature = "tun-tcp")]
    pub udp_dispatcher: Option<Arc<dyn TunUdpDispatcher>>,
    pub stats: DynStatsCollector,
    pub outbound_tags: Arc<[Box<str>]>,
    pub streams: StreamBudget,
    pub establishment_timeout: Duration,
    pub max_streams_per_connection: u32,
    pub xudp_global: Arc<dyn XudpMigrationTableHandle>,
    pub resource_budgets: Option<Arc<CoreResourceBudgets>>,
    pub endpoint_context: Option<crate::proxy_protocol::InboundEndpointContext>,
    pub brutal: Option<weneed_config_adapter::NativeBrutalPlan>,
    pub parent_policy: Option<Arc<crate::AdmittedPolicySession>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
pub trait RuntimeMuxHooks: Send + Sync + 'static {
    fn create_outbound_mux_pool(
        &self,
        plan: NativeOutboundMultiplexPlan,
        udp_encoding: Option<VlessUdpEncoding>,
        carrier: crate::vless_raw_native::RawEndpoint,
    ) -> Arc<dyn OutboundMuxPoolHandle>;

    fn serve_inbound_sing_mux_io<'a>(
        &'a self,
        io: Box<dyn BoxedAsyncIo>,
        require_padding: bool,
        ctx: InboundMuxDispatchContext,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(), crate::AsyncSocksSessionError>>;

    fn serve_inbound_forward_mux_cool_io<'a>(
        &'a self,
        io: Box<dyn BoxedAsyncIo>,
        ctx: InboundMuxDispatchContext,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(), crate::AsyncSocksSessionError>>;
}

#[cfg(feature = "experimental-vless-raw-async")]
static RUNTIME_MUX_HOOKS: OnceLock<Arc<dyn RuntimeMuxHooks>> = OnceLock::new();

#[cfg(feature = "experimental-vless-raw-async")]
pub fn register_runtime_mux_hooks(hooks: Arc<dyn RuntimeMuxHooks>) {
    let _ = RUNTIME_MUX_HOOKS.set(hooks);
}

#[cfg(feature = "experimental-vless-raw-async")]
pub fn runtime_mux_hooks() -> Option<&'static Arc<dyn RuntimeMuxHooks>> {
    RUNTIME_MUX_HOOKS.get()
}

#[cfg(feature = "experimental-vless-raw-async")]
struct UnregisteredOutboundMuxPool;

#[cfg(feature = "experimental-vless-raw-async")]
impl OutboundMuxPoolHandle for UnregisteredOutboundMuxPool {
    fn only_tcp(&self) -> bool {
        true
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_arc(self: std::sync::Arc<Self>) -> std::sync::Arc<dyn Any + Send + Sync> {
        self
    }

    fn open_tcp<'a>(
        &'a self,
        _target: &'a weneed_routing_core::Destination,
        _deadline: Instant,
        _cancel: &'a CancellationToken,
        _expected_scope: Option<ResolverScope>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async {
            Err(VlessRawFailure::new(
                crate::VlessRawPhase::Connect,
                crate::VlessRawFailureKind::Internal,
            ))
        })
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[must_use]
pub fn create_outbound_mux_pool(
    plan: NativeOutboundMultiplexPlan,
    udp_encoding: Option<VlessUdpEncoding>,
    carrier: crate::vless_raw_native::RawEndpoint,
) -> Arc<dyn OutboundMuxPoolHandle> {
    let Some(hooks) = runtime_mux_hooks() else {
        return Arc::new(UnregisteredOutboundMuxPool);
    };
    hooks.create_outbound_mux_pool(plan, udp_encoding, carrier)
}

/// Serves an inbound sing-mux stream via registered runtime mux hooks.
///
/// # Errors
///
/// Returns [`crate::AsyncSocksSessionError`] if mux hooks are unregistered or session handling fails.
#[cfg(feature = "experimental-vless-raw-async")]
pub async fn serve_inbound_sing_mux_io<IO: BoxedAsyncIo>(
    io: IO,
    require_padding: bool,
    ctx: InboundMuxDispatchContext,
    cancel: &CancellationToken,
) -> Result<(), crate::AsyncSocksSessionError> {
    let Some(hooks) = runtime_mux_hooks() else {
        return Err(crate::SocksSessionError::Dispatch(crate::TcpDispatchError::Internal).into());
    };
    hooks
        .serve_inbound_sing_mux_io(Box::new(io), require_padding, ctx, cancel)
        .await
}

/// Serves an inbound forward `mux.cool` stream via registered runtime mux hooks.
///
/// # Errors
///
/// Returns [`crate::AsyncSocksSessionError`] if mux hooks are unregistered or session handling fails.
#[cfg(feature = "experimental-vless-raw-async")]
pub async fn serve_inbound_forward_mux_cool_io<IO: BoxedAsyncIo>(
    io: IO,
    ctx: InboundMuxDispatchContext,
    cancel: &CancellationToken,
) -> Result<(), crate::AsyncSocksSessionError> {
    let Some(hooks) = runtime_mux_hooks() else {
        return Err(crate::SocksSessionError::Dispatch(crate::TcpDispatchError::Internal).into());
    };
    hooks
        .serve_inbound_forward_mux_cool_io(Box::new(io), ctx, cancel)
        .await
}

// =========================================================================
// 4. Runtime Dial Hooks (`happy_eyeballs` + `unix_outbound` remain in `weneed-runtime`)
// =========================================================================

/// Boxed future returned by [`RuntimeDialHooks::connect_plain_tcp_happy_eyeballs`].
#[cfg(feature = "experimental-vless-raw-async")]
pub type HappyEyeballsConnectFuture<'a> = NativeFuture<
    'a,
    Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure>,
>;

/// Boxed future returned by [`RuntimeDialHooks::connect_plain_tcp_platform_happy_eyeballs`].
#[cfg(feature = "experimental-vless-raw-async")]
pub type PlatformHappyEyeballsConnectFuture<'a> = NativeFuture<
    'a,
    Result<
        (
            weneed_platform_net::PlatformTcpStream,
            PathLease,
            Option<ConnectionPermit>,
        ),
        VlessRawFailure,
    >,
>;

#[cfg(feature = "experimental-vless-raw-async")]
pub trait RuntimeDialHooks: Send + Sync + 'static {
    #[allow(
        clippy::too_many_arguments,
        reason = "Runtime Happy Eyeballs dial hook passes platform, purpose, candidate addresses, deadline, scope, and cancellation"
    )]
    fn connect_plain_tcp_happy_eyeballs<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &'a [(SocketAddr, Option<IpAddr>)],
        limit: Instant,
        scope: Option<ResolverScope>,
        cancel: &'a CancellationToken,
    ) -> HappyEyeballsConnectFuture<'a>;

    #[allow(
        clippy::too_many_arguments,
        reason = "Runtime platform Happy Eyeballs dial hook preserves anti-DPI and session cancellation state alongside candidates"
    )]
    fn connect_plain_tcp_platform_happy_eyeballs<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &'a [(SocketAddr, Option<IpAddr>)],
        limit: Instant,
        scope: Option<ResolverScope>,
        cancel: &'a CancellationToken,
        _session_cancel: &'a CancellationToken,
        _anti_dpi_active: bool,
    ) -> PlatformHappyEyeballsConnectFuture<'a> {
        let fut =
            self.connect_plain_tcp_happy_eyeballs(platform, purpose, candidates, limit, scope, cancel);
        Box::pin(async move {
            fut.await
                .map(|(stream, lease, permit)| (weneed_platform_net::PlatformTcpStream::Connected(stream), lease, permit))
        })
    }

    #[cfg(unix)]
    fn connect_outbound_unix_stream<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        path: &'a str,
        buffers: crate::policy_types::UnixDialBuffers,
        deadline: Instant,
        cancel: &'a CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> NativeFuture<'a, Result<(tokio::net::UnixStream, PathLease), VlessRawFailure>>;
}

#[cfg(feature = "experimental-vless-raw-async")]
static RUNTIME_DIAL_HOOKS: OnceLock<Arc<dyn RuntimeDialHooks>> = OnceLock::new();

#[cfg(feature = "experimental-vless-raw-async")]
pub fn register_runtime_dial_hooks(hooks: Arc<dyn RuntimeDialHooks>) {
    let _ = RUNTIME_DIAL_HOOKS.set(hooks);
}

#[cfg(feature = "experimental-vless-raw-async")]
pub fn runtime_dial_hooks() -> Option<&'static Arc<dyn RuntimeDialHooks>> {
    RUNTIME_DIAL_HOOKS.get()
}

// =========================================================================
// 5. Transparent Inbound Dispatch Seam (`sni_router` -> `transparent_inbound`)
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
pub trait TransparentInboundTarget: Send + Sync + 'static {
    #[allow(
        clippy::too_many_arguments,
        reason = "Transparent inbound seam preserves full TCP session dispatch, policy, observer, and budget context"
    )]
    fn serve_tcp_io<'a>(
        &'a self,
        tcp_socket: tokio::net::TcpStream,
        route_local: SocketAddr,
        peer: SocketAddr,
        dispatcher: &'a dyn NativeTcpDispatcher<Session = RawUploadReady>,
        admitted_at: Instant,
        policy: crate::SocksSessionPolicy,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        streams: &'a StreamBudget,
    ) -> NativeFuture<'a, AsyncRawSocksSessionReport>;

    #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
    #[allow(
        clippy::too_many_arguments,
        reason = "Linux/Android TPROXY UDP seam passes listener socket, ACL, dispatchers, policy, stats, budgets, and cancellation tokens"
    )]
    fn run_tproxy_udp(
        self: Arc<Self>,
        _std_socket: std::net::UdpSocket,
        _access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        _udp_dispatcher: Arc<dyn crate::udp_hooks::TunUdpDispatcher>,
        _policy_enforcer: Arc<crate::connection_policy::PolicyEnforcer>,
        _stats: crate::stats_hooks::DynStatsCollector,
        _outbound_tags: Arc<[Box<str>]>,
        _establishment_timeout: Duration,
        _shutdown_timeout: Duration,
        _resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
        _parent: CancellationToken,
        _stop: CancellationToken,
    ) -> NativeFuture<'static, ()> {
        Box::pin(async {})
    }
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "unit_tests/vision_mux_carrier_direct_tests.rs"]
mod vision_mux_carrier_direct_tests;
