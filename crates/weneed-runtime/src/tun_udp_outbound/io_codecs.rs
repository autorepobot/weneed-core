// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::InboundAccessControl;
use weneed_protocols::udp_hooks::TunUdpError;
use weneed_routing_core::{EgressDecision, EgressFilter};
use weneed_vless_session::{OutboundRequestSent, OutboundSession};
use weneed_vmess_wire::{BodyEncoder, ClientResponse};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_vmess_wire::{decode_packet_addr, encode_packet_addr};

#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-ws"))]
use super::connections::WsMaintAbortGuard;
use crate::network_causal::NetworkOwnerKind;
use crate::platform_network::LeasedUdpSocket;
use crate::vless_raw_io::RawIo;
use crate::{NetworkAuthority, PathLease};

const MAX_FRAME: usize = 65_535;

/// The existing raw transport owner wakes on invalidation. The authority lock
/// gates only one nonblocking IO poll and retains valid old-path bindings.
pub(crate) struct GatedRawIo {
    pub(super) inner: RawIo,
    pub(super) authority: NetworkAuthority,
    pub(super) lease: PathLease,
    pub(super) establishing: bool,
    pub(super) scope: Option<crate::ResolverScope>,
    #[cfg(feature = "transport-httpupgrade")]
    pub(super) http_upgrade_prefix: bytes::Bytes,
}
pub(super) fn raw_gate<T>(
    authority: &NetworkAuthority,
    lease: &PathLease,
    establishing: bool,
    scope: Option<crate::ResolverScope>,
    serialize: bool,
    operation: impl FnOnce() -> T,
) -> Result<T, crate::NetworkAdmissionError> {
    let guard = |operation| {
        if establishing {
            authority.with_establishment_admission(Some(lease), scope, operation)
        } else {
            authority.with_path_lease_admission(lease, operation)
        }
    };
    let result = if serialize {
        guard(operation)
    } else {
        // QUIC locks the connection before checking the lease on real UDP I/O.
        // Keep that lock order when polling the application stream.
        let admitted = if establishing {
            authority.with_establishment_admission(Some(lease), scope, || ())
        } else {
            authority.with_path_lease_admission(lease, || ())
        };
        admitted.map(|()| operation())
    };
    if result.is_err() && lease.is_cancelled() {
        lease.observe_cancellation(NetworkOwnerKind::RawIo);
    }
    result
}
impl AsyncRead for GatedRawIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        raw_gate(
            &this.authority,
            &this.lease,
            this.establishing,
            this.scope,
            this.inner.serializes_lease_poll(),
            || {
                #[cfg(feature = "transport-httpupgrade")]
                if crate::prefixed_io::read_prefix(&mut this.http_upgrade_prefix, output) {
                    return Poll::Ready(Ok(()));
                }
                Pin::new(&mut this.inner).poll_read(cx, output)
            },
        )
        .unwrap_or_else(|_| Poll::Ready(Err(path_error())))
    }
}
impl AsyncWrite for GatedRawIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        raw_gate(
            &this.authority,
            &this.lease,
            this.establishing,
            this.scope,
            this.inner.serializes_lease_poll(),
            || Pin::new(&mut this.inner).poll_write(cx, bytes),
        )
        .unwrap_or_else(|_| Poll::Ready(Err(path_error())))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        raw_gate(
            &this.authority,
            &this.lease,
            this.establishing,
            this.scope,
            this.inner.serializes_lease_poll(),
            || Pin::new(&mut this.inner).poll_flush(cx),
        )
        .unwrap_or_else(|_| Poll::Ready(Err(path_error())))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
pub(super) fn path_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "UDP path lease invalidated",
    )
}

pub(crate) enum RuntimeUdpReader {
    #[cfg(test)]
    Direct(Arc<LeasedUdpSocket>),
    DirectGuarded {
        socket: Arc<LeasedUdpSocket>,
        peer: SocketAddr,
        egress_filter: Option<Arc<EgressFilter>>,
        active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
        netns: Option<Box<str>>,
    },
    Raw(Box<RawReader>),
    Trojan {
        reader: Box<crate::trojan_udp::TrojanUdpReader<tokio::io::ReadHalf<GatedRawIo>>>,
        owner: crate::trojan_udp::FixedTargetReplyOwner,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan {
        reader: Box<
            crate::trojan_udp::TrojanUdpReader<
                tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>,
            >,
        >,
        owner: crate::trojan_udp::FixedTargetReplyOwner,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpReader>),
    Vmess(Box<VmessReader>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmess {
        reader: Box<VmessReader<tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>>>,
        packet_addr: bool,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVless {
        reader: Box<
            VlessNativeUdpReader<tokio::io::ReadHalf<crate::outbound_mux_pool::RawMuxCarrierIo>>,
        >,
        packet_addr: bool,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    SocksUdp(Box<crate::proxy_outbound::SocksUdpReader>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Mux(Box<crate::outbound_mux_pool::MuxUdpReader>),
}
pub(crate) enum RuntimeUdpWriter {
    Direct(Arc<LeasedUdpSocket>),
    Raw(tokio::io::WriteHalf<GatedRawIo>),
    Trojan(Box<crate::trojan_udp::TrojanUdpWriter<tokio::io::WriteHalf<GatedRawIo>>>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan {
        writer: Box<
            crate::trojan_udp::TrojanUdpWriter<
                tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>,
            >,
        >,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<
            crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpWriter>),
    Vmess(Box<VmessWriter>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmess {
        writer: Box<VmessWriter<tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>>>,
        packet_addr_target: Option<SocketAddr>,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVless {
        io: tokio::io::WriteHalf<crate::outbound_mux_pool::RawMuxCarrierIo>,
        packet_addr_target: Option<SocketAddr>,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    SocksUdp(Box<crate::proxy_outbound::SocksUdpWriter>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Mux(Box<crate::outbound_mux_pool::MuxUdpWriter>),
}
impl RuntimeUdpReader {
    /// Cancellation safe: every consumed byte is retained in the reader owner.
    pub(crate) async fn recv(&mut self) -> Result<Vec<u8>, TunUdpError> {
        match self {
            #[cfg(test)]
            Self::Direct(socket) => {
                let mut payload = vec![0; MAX_FRAME + 1];
                let length = socket.recv(&mut payload).await?;
                payload.truncate(length);
                Ok(payload)
            }
            Self::DirectGuarded {
                socket,
                peer,
                egress_filter,
                active_tun_subnets,
                netns,
            } => loop {
                let mut payload = vec![0; MAX_FRAME + 1];
                let length = socket.recv(&mut payload).await?;
                if active_tun_subnets.is_self_loop(netns.as_deref(), peer.ip()) {
                    continue;
                }
                if let Some(filter) = egress_filter.as_ref()
                    && InboundAccessControl::evaluate_egress_udp(filter, peer.ip(), peer.port()).0
                        != EgressDecision::Allow
                {
                    continue;
                }
                payload.truncate(length);
                return Ok(payload);
            },
            Self::Raw(reader) => reader.recv().await,
            Self::Trojan { reader, owner } => {
                let packet = reader.recv().await?;
                owner.admit(&packet)?;
                Ok(packet.payload)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { reader, owner } => {
                let packet = reader.recv().await?;
                owner.admit(&packet)?;
                Ok(packet.payload)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(reader) => reader.recv().await.map_err(Into::into),
            Self::Vmess(reader) => reader.recv().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess {
                reader,
                packet_addr,
                ..
            } => {
                let pkt = reader.recv().await?;
                if *packet_addr {
                    decode_packet_addr(&pkt)
                        .map(|(_src, data)| data.to_vec())
                        .map_err(|_| TunUdpError::Wire)
                } else {
                    Ok(pkt)
                }
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless {
                reader,
                packet_addr,
                ..
            } => {
                let pkt = reader.recv().await?;
                if *packet_addr {
                    decode_packet_addr(&pkt)
                        .map(|(_src, data)| data.to_vec())
                        .map_err(|_| TunUdpError::Wire)
                } else {
                    Ok(pkt)
                }
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(reader) => reader.recv().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(reader) => reader.recv().await,
        }
    }
}
impl RuntimeUdpWriter {
    /// The owner closes a session if this future is cancelled after a partial
    /// frame; it must never retry that frame on the same byte stream.
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<(), TunUdpError> {
        if payload.len() > MAX_FRAME {
            return Err(TunUdpError::Wire);
        }
        match self {
            Self::Direct(socket) => {
                let count = socket.send(payload).await?;
                if count != payload.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                Ok(())
            }
            Self::Raw(writer) => {
                let mut framed = Vec::with_capacity(payload.len() + 2);
                weneed_vless_wire::encode_datagram(&mut framed, payload)
                    .map_err(|_| TunUdpError::Wire)?;
                writer.write_all(&framed).await?;
                writer.flush().await?;
                Ok(())
            }
            Self::Trojan(writer) => writer.send_fixed(payload).await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { writer, .. } => writer.send_fixed(payload).await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(writer) => writer.send(payload).await.map_err(Into::into),
            Self::Vmess(writer) => writer.send(payload).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess {
                writer,
                packet_addr_target,
                ..
            } => {
                if let Some(addr) = *packet_addr_target {
                    let encoded = encode_packet_addr(addr, payload);
                    writer.send(&encoded).await
                } else {
                    writer.send(payload).await
                }
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless {
                io,
                packet_addr_target,
                ..
            } => {
                let mut framed = Vec::with_capacity(payload.len() + 32);
                if let Some(addr) = *packet_addr_target {
                    let encoded = encode_packet_addr(addr, payload);
                    weneed_vless_wire::encode_datagram(&mut framed, &encoded)
                        .map_err(|_| TunUdpError::Wire)?;
                } else {
                    weneed_vless_wire::encode_datagram(&mut framed, payload)
                        .map_err(|_| TunUdpError::Wire)?;
                }
                io.write_all(&framed).await?;
                io.flush().await?;
                Ok(())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(writer) => writer.send(payload).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(writer) => writer.send(payload).await,
        }
    }

    pub(crate) async fn close(&mut self) -> Result<(), TunUdpError> {
        match self {
            Self::Trojan(writer) => writer.shutdown().await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan {
                writer,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            } => {
                let res = writer.shutdown().await;
                #[cfg(feature = "transport-ws")]
                if let Some(mut maintenance) = ws_maintenance.take() {
                    let _ = maintenance.join_retirement().await;
                }
                res.map_err(Into::into)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(writer) => writer.close().await.map_err(Into::into),
            Self::Direct(_) | Self::Raw(_) | Self::Vmess(_) => Ok(()),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess { .. } | Self::SocksUdp(_) => Ok(()),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless { io, .. } => {
                let _ = io.shutdown().await;
                Ok(())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(writer) => writer.close().await,
        }
    }

    pub(crate) async fn finish(&mut self) -> Result<(), TunUdpError> {
        match self {
            Self::Direct(_) | Self::Raw(_) | Self::Trojan(_) => Ok(()),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { .. } | Self::Shadowsocks(_) | Self::NativeVless { .. } => Ok(()),
            Self::Vmess(writer) => writer.finish().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess { writer, .. } => writer.finish().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(writer) => writer.finish().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(writer) => writer.close().await,
        }
    }
}

pub(super) const MAX_VMESS_RESPONSE_HEADER_PLAINTEXT: usize = 4 + 255;
pub(super) const MAX_VMESS_RESPONSE_HEADER: usize = 18 + MAX_VMESS_RESPONSE_HEADER_PLAINTEXT + 16;
pub(super) const VMESS_BODY_READ_SIZE: usize = 8192;

pub(crate) struct VmessWriter<W = tokio::io::WriteHalf<GatedRawIo>> {
    pub(super) io: W,
    pub(super) encoder: BodyEncoder,
    pub(super) finish_frame: Option<Vec<u8>>,
    pub(super) finish_offset: usize,
    pub(super) finished: bool,
}
impl<W> VmessWriter<W> {
    pub(super) fn new(io: W, encoder: BodyEncoder) -> Self {
        Self {
            io,
            encoder,
            finish_frame: None,
            finish_offset: 0,
            finished: false,
        }
    }
}
impl<W: AsyncWrite + Unpin> VmessWriter<W> {
    pub(super) async fn send(&mut self, payload: &[u8]) -> Result<(), TunUdpError> {
        // One datagram advances the encoder once. If this write is cancelled
        // after a partial frame, the session owner discards the whole stream.
        let framed = self
            .encoder
            .encode_packet(payload)
            .map_err(|_| TunUdpError::Wire)?;
        if !framed.is_empty() {
            self.io.write_all(&framed).await?;
            self.io.flush().await?;
        }
        Ok(())
    }

    pub(super) async fn finish(&mut self) -> Result<(), TunUdpError> {
        if self.finished {
            return Ok(());
        }
        if self.finish_frame.is_none() {
            self.finish_frame = Some(self.encoder.finish().map_err(|_| TunUdpError::Wire)?);
        }
        let Some(frame) = self.finish_frame.as_deref() else {
            return Err(TunUdpError::Wire);
        };
        while let Some(remaining) = frame.get(self.finish_offset..) {
            if remaining.is_empty() {
                break;
            }
            let count = self.io.write(remaining).await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            self.finish_offset = self.finish_offset.saturating_add(count);
        }
        self.io.flush().await?;
        self.finished = true;
        Ok(())
    }
}

pub(crate) struct VmessReader<R = tokio::io::ReadHalf<GatedRawIo>> {
    pub(super) io: R,
    pub(super) response: ClientResponse,
    pub(super) prefix: Vec<u8>,
    pub(super) packets: VecDeque<Vec<u8>>,
    pub(super) end: Option<TunUdpError>,
}
impl<R> VmessReader<R> {
    pub(super) fn new(io: R, response: ClientResponse) -> Self {
        Self {
            io,
            response,
            prefix: Vec::with_capacity(MAX_VMESS_RESPONSE_HEADER),
            packets: VecDeque::new(),
            end: None,
        }
    }

    pub(super) fn decode_body(&mut self, input: &[u8]) -> Result<(), TunUdpError> {
        let decoded = self
            .response
            .decode_body(input)
            .map_err(|_| TunUdpError::Wire)?;
        self.packets.extend(decoded);
        Ok(())
    }
}
impl<R: AsyncRead + Unpin> VmessReader<R> {
    /// Cancellation safe: socket reads retain all consumed bytes in the wire
    /// decoder, and an authenticated datagram is never split across recv calls.
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>, TunUdpError> {
        loop {
            if let Some(packet) = self.packets.pop_front() {
                return Ok(packet);
            }
            if let Some(error) = &self.end {
                return Err(error.clone());
            }
            if let Err(error) = self.advance().await {
                self.end = Some(error);
            }
        }
    }

    pub(super) async fn advance(&mut self) -> Result<(), TunUdpError> {
        if self.response.header().is_none() {
            let Some(remaining) = MAX_VMESS_RESPONSE_HEADER.checked_sub(self.prefix.len()) else {
                return Err(TunUdpError::Wire);
            };
            if remaining == 0 {
                return Err(TunUdpError::Wire);
            }
            let mut input = [0; MAX_VMESS_RESPONSE_HEADER];
            let Some(read_buf) = input.get_mut(..remaining) else {
                return Err(TunUdpError::Wire);
            };
            let count = self.io.read(read_buf).await?;
            if count == 0 {
                return Err(vmess_eof());
            }
            let Some(received) = input.get(..count) else {
                return Err(TunUdpError::Wire);
            };
            self.prefix.extend_from_slice(received);
            let Some((_metadata, consumed)) = self
                .response
                .decode_header(&self.prefix)
                .map_err(|_| TunUdpError::Wire)?
            else {
                return Ok(());
            };
            if consumed > self.prefix.len() {
                return Err(TunUdpError::Wire);
            }
            let body = self.prefix.split_off(consumed);
            self.prefix.clear();
            self.decode_body(&body)?;
        } else {
            let mut input = [0; VMESS_BODY_READ_SIZE];
            let count = self.io.read(&mut input).await?;
            if count == 0 {
                return Err(vmess_eof());
            }
            let Some(received) = input.get(..count) else {
                return Err(TunUdpError::Wire);
            };
            self.decode_body(received)?;
        }
        if self.response.is_terminated() {
            return Err(vmess_eof());
        }
        Ok(())
    }
}

pub(super) fn vmess_eof() -> TunUdpError {
    io::Error::from(io::ErrorKind::UnexpectedEof).into()
}

pub(crate) struct RawReader {
    pub(super) io: tokio::io::ReadHalf<GatedRawIo>,
    pub(super) response: Option<OutboundSession<OutboundRequestSent>>,
    pub(super) prefix: Vec<u8>,
    pub(super) frame: Vec<u8>,
    pub(super) offset: usize,
    pub(super) length: Option<usize>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: bool,
}
impl RawReader {
    pub(super) async fn byte(&mut self) -> Result<u8, TunUdpError> {
        let mut byte = [0];
        if self.io.read(&mut byte).await? == 0 {
            #[cfg(feature = "transport-mkcp")]
            if self.mkcp && self.response.is_none() && self.prefix.is_empty() {
                return Err(TunUdpError::MkcpEof);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let [value] = byte;
        Ok(value)
    }
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>, TunUdpError> {
        // Original v0 response state machine validates the bounded prefix once.
        while self.response.is_some() {
            let byte = self.byte().await?;
            self.prefix.push(byte);
            if self.prefix.len() == 1 && byte != 0 {
                return Err(TunUdpError::Wire);
            }
            if let Some(&addons_len) = self.prefix.get(1)
                && self.prefix.len() == 2 + usize::from(addons_len)
            {
                let Some(response) = self.response.take() else {
                    return Err(TunUdpError::Wire);
                };
                response
                    .read_response(&mut self.prefix.as_slice())
                    .map_err(|_| TunUdpError::Wire)?;
                self.prefix.clear();
            }
        }
        let length = loop {
            if let Some(length) = self.length {
                break length;
            }
            let byte = self.byte().await?;
            self.prefix.push(byte);
            if let [hi, lo] = self.prefix.as_slice() {
                let length = usize::from(u16::from_be_bytes([*hi, *lo]));
                self.prefix.clear();
                self.frame
                    .try_reserve_exact(length)
                    .map_err(|_| TunUdpError::Wire)?;
                self.frame.resize(length, 0);
                self.offset = 0;
                self.length = Some(length);
                break length;
            }
        };
        while self.offset < length {
            let Some(slot) = self.frame.get_mut(self.offset..) else {
                return Err(TunUdpError::Wire);
            };
            let count = self.io.read(slot).await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            self.offset = self.offset.saturating_add(count);
        }
        self.length = None;
        Ok(std::mem::take(&mut self.frame))
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) struct VlessNativeUdpReader<R> {
    pub(super) io: R,
    pub(super) prefix: Vec<u8>,
    pub(super) frame: Vec<u8>,
    pub(super) offset: usize,
    pub(super) length: Option<usize>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: bool,
}
#[cfg(feature = "experimental-vless-raw-async")]
impl<R> VlessNativeUdpReader<R> {
    pub(super) fn new(io: R, #[cfg(feature = "transport-mkcp")] mkcp: bool) -> Self {
        Self {
            io,
            prefix: Vec::new(),
            frame: Vec::new(),
            offset: 0,
            length: None,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
        }
    }
}
#[cfg(feature = "experimental-vless-raw-async")]
impl<R: AsyncRead + Unpin> VlessNativeUdpReader<R> {
    pub(super) async fn byte(&mut self) -> Result<u8, TunUdpError> {
        let mut byte = [0];
        if self.io.read(&mut byte).await? == 0 {
            #[cfg(feature = "transport-mkcp")]
            if self.mkcp && self.prefix.is_empty() && self.length.is_none() {
                return Err(TunUdpError::MkcpEof);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let [value] = byte;
        Ok(value)
    }

    pub(super) async fn recv(&mut self) -> Result<Vec<u8>, TunUdpError> {
        let length = loop {
            if let Some(length) = self.length {
                break length;
            }
            let byte = self.byte().await?;
            self.prefix.push(byte);
            if let [hi, lo] = self.prefix.as_slice() {
                let length = usize::from(u16::from_be_bytes([*hi, *lo]));
                self.prefix.clear();
                self.frame
                    .try_reserve_exact(length)
                    .map_err(|_| TunUdpError::Wire)?;
                self.frame.resize(length, 0);
                self.offset = 0;
                self.length = Some(length);
                break length;
            }
        };
        while self.offset < length {
            let Some(slot) = self.frame.get_mut(self.offset..) else {
                return Err(TunUdpError::Wire);
            };
            let count = self.io.read(slot).await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            self.offset = self.offset.saturating_add(count);
        }
        self.length = None;
        Ok(std::mem::take(&mut self.frame))
    }
}
