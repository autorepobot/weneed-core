// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::InboundAccessControl;
use weneed_protocols::udp_hooks::UdpDispatchError;
#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
use weneed_protocols::vless_raw_io::FramedResponse;
use weneed_routing_core::{EgressDecision, EgressFilter};
use weneed_vmess_wire::{BodyEncoder, ClientResponse};
use weneed_vmess_wire::{decode_packet_addr, encode_packet_addr};

#[cfg(feature = "transport-ws")]
use super::connections::WsMaintAbortGuard;
use crate::platform_network::LeasedUdpSocket;

const MAX_FRAME: usize = 65_535;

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
    NativeTrojan {
        reader: Box<
            crate::trojan_udp::TrojanUdpReader<
                tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>,
            >,
        >,
        owner: crate::trojan_udp::FixedTargetReplyOwner,
    },
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpReader>),
    NativeVmess {
        reader: Box<VmessReader<tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>>>,
        packet_addr: bool,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<super::vmess_ws::VmessWebSocket>>,
    },
    NativeVless {
        reader: Box<
            VlessNativeUdpReader<tokio::io::ReadHalf<crate::outbound_mux_pool::RawMuxCarrierIo>>,
        >,
        packet_addr: bool,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    SocksUdp(Box<crate::proxy_outbound::SocksUdpReader>),
    Mux(Box<crate::outbound_mux_pool::MuxUdpReader>),
}
pub(crate) enum RuntimeUdpWriter {
    Direct(Arc<LeasedUdpSocket>),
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
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpWriter>),
    NativeVmess {
        writer: Box<VmessWriter<tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>>>,
        packet_addr_target: Option<SocketAddr>,
    },
    NativeVless {
        io: tokio::io::WriteHalf<crate::outbound_mux_pool::RawMuxCarrierIo>,
        packet_addr_target: Option<SocketAddr>,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    SocksUdp(Box<crate::proxy_outbound::SocksUdpWriter>),
    Mux(Box<crate::outbound_mux_pool::MuxUdpWriter>),
}

pub(super) async fn finish_trojan<W: AsyncWrite + Unpin>(
    writer: &mut crate::trojan_udp::TrojanUdpWriter<W>,
    #[cfg(feature = "transport-ws")]
    ws: &mut Option<crate::ws_transport::WsMaintenance<
        crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
    >>,
) -> Result<(), UdpDispatchError> {
    let result = writer.shutdown().await.map_err(UdpDispatchError::from);
    #[cfg(feature = "transport-ws")]
    if let Some(maintenance) = ws {
        return result.and(maintenance.join_retirement().await.require_closed().map_err(Into::into));
    }
    result
}

impl RuntimeUdpReader {
    /// Cancellation safe: every consumed byte is retained in the reader owner.
    pub(crate) async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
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
            Self::NativeTrojan { reader, owner } => {
                let packet = reader.recv().await?;
                owner.admit(&packet)?;
                Ok(packet.payload)
            }
            Self::Shadowsocks(reader) => reader.recv().await.map_err(Into::into),
            Self::NativeVmess {
                reader,
                packet_addr,
                ..
            } => {
                let pkt = reader.recv().await?;
                if *packet_addr {
                    decode_packet_addr(&pkt)
                        .map(|(_src, data)| data.to_vec())
                        .map_err(|_| UdpDispatchError::Wire)
                } else {
                    Ok(pkt)
                }
            }
            Self::NativeVless {
                reader,
                packet_addr,
                ..
            } => {
                let pkt = reader.recv().await?;
                if *packet_addr {
                    decode_packet_addr(&pkt)
                        .map(|(_src, data)| data.to_vec())
                        .map_err(|_| UdpDispatchError::Wire)
                } else {
                    Ok(pkt)
                }
            }
            Self::SocksUdp(reader) => reader.recv().await,
            Self::Mux(reader) => reader.recv().await,
        }
    }
}
impl RuntimeUdpWriter {
    /// The owner closes a session if this future is cancelled after a partial
    /// frame; it must never retry that frame on the same byte stream.
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_FRAME {
            return Err(UdpDispatchError::Wire);
        }
        match self {
            Self::Direct(socket) => {
                let count = socket.send(payload).await?;
                if count != payload.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                Ok(())
            }
            Self::NativeTrojan { writer, .. } => writer.send_fixed(payload).await.map_err(Into::into),
            Self::Shadowsocks(writer) => writer.send(payload).await.map_err(Into::into),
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
            Self::NativeVless {
                io,
                packet_addr_target,
                ..
            } => {
                let mut framed = Vec::with_capacity(payload.len() + 32);
                if let Some(addr) = *packet_addr_target {
                    let encoded = encode_packet_addr(addr, payload);
                    weneed_vless_wire::encode_datagram(&mut framed, &encoded)
                        .map_err(|_| UdpDispatchError::Wire)?;
                } else {
                    weneed_vless_wire::encode_datagram(&mut framed, payload)
                        .map_err(|_| UdpDispatchError::Wire)?;
                }
                io.write_all(&framed).await?;
                io.flush().await?;
                Ok(())
            }
            Self::SocksUdp(writer) => writer.send(payload).await,
            Self::Mux(writer) => writer.send(payload).await,
        }
    }

    pub(crate) async fn close(&mut self) -> Result<(), UdpDispatchError> {
        weneed_protocols::udp_hooks::bounded_retirement(self.retire_transport()).await
    }

    async fn retire_transport(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::NativeTrojan {
                writer,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            } => finish_trojan(
                writer,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            ).await,
            Self::Shadowsocks(writer) => writer.finish_association().await.map_err(Into::into),
            Self::NativeVmess { writer, .. } => writer.close().await,
            Self::SocksUdp(writer) => writer.finish_association().await,
            Self::Direct(_) => Ok(()),
            Self::NativeVless { io, .. } => io.shutdown().await.map_err(Into::into),
            Self::Mux(writer) => writer.close().await,
        }
    }

    pub(crate) async fn finish(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::Direct(_) | Self::NativeTrojan { .. }
            | Self::NativeVless { .. } => Ok(()),
            Self::Shadowsocks(writer) => writer.finish_upload().await,
            Self::NativeVmess { writer, .. } => writer.finish().await,
            Self::SocksUdp(writer) => writer.finish().await,
            Self::Mux(writer) => writer.close().await,
        }
    }
}

pub(super) const MAX_VMESS_RESPONSE_HEADER_PLAINTEXT: usize = 4 + 255;
pub(super) const MAX_VMESS_RESPONSE_HEADER: usize = 18 + MAX_VMESS_RESPONSE_HEADER_PLAINTEXT + 16;
pub(super) const VMESS_BODY_READ_SIZE: usize = 8192;

#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
struct HttpRetirement {
    end: Arc<FramedResponse>,
    cancel: weneed_reality_server_flight::CancellationToken,
    deadline: Option<tokio::time::Instant>,
    result: Option<Result<(), UdpDispatchError>>,
}

pub(crate) struct VmessWriter<W> {
    pub(super) io: W,
    pub(super) encoder: BodyEncoder,
    pub(super) finish_frame: Option<Vec<u8>>,
    pub(super) finish_offset: usize,
    pub(super) finished: bool,
    sending: bool,
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    http: Option<HttpRetirement>,
    #[cfg(feature = "transport-xhttp")]
    request_shutdown: Option<weneed_reality_server_flight::CancellationToken>,
    #[cfg(feature = "transport-ws")]
    websocket: Option<Arc<super::vmess_ws::VmessWebSocket>>,
}
impl<W> VmessWriter<W> {
    pub(super) fn new(io: W, encoder: BodyEncoder) -> Self {
        Self {
            io,
            encoder,
            finish_frame: None,
            finish_offset: 0,
            finished: false,
            sending: false,
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            http: None,
            #[cfg(feature = "transport-xhttp")]
            request_shutdown: None,
            #[cfg(feature = "transport-ws")]
            websocket: None,
        }
    }

    #[cfg(feature = "transport-ws")]
    pub(super) fn with_websocket(
        mut self,
        owner: Option<Arc<super::vmess_ws::VmessWebSocket>>,
    ) -> Self {
        self.websocket = owner;
        self
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn with_request_shutdown(
        mut self,
        end: Option<weneed_reality_server_flight::CancellationToken>,
    ) -> Self {
        self.request_shutdown = end;
        self
    }
}
impl<W: AsyncWrite + Unpin> VmessWriter<W> {
    pub(super) async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
        if let Some(http) = &self.http {
            http.end.check()?;
        }
        if self.sending || self.finish_frame.is_some() || self.finished {
            return Err(UdpDispatchError::Wire);
        }
        // One datagram advances the encoder once. If this write is cancelled
        // after a partial frame, the session owner discards the whole stream.
        let framed = self
            .encoder
            .encode_packet(payload)
            .map_err(|error| match error {
                weneed_vmess_wire::VmessError::PacketTooLarge { actual, maximum } => {
                    UdpDispatchError::DatagramTooLarge { actual, maximum }
                }
                _ => UdpDispatchError::Wire,
            })?;
        if framed.is_empty() {
            return Err(UdpDispatchError::EmptyDatagramUnsupported);
        }
        self.sending = true;
        self.io.write_all(&framed).await?;
        self.io.flush().await?;
        self.sending = false;
        Ok(())
    }

    // A directional finish still permits late datagrams. Only a full
    // association close can give up the independent download.
    pub(super) async fn close(&mut self) -> Result<(), UdpDispatchError> {
        #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
        if let Some(http) = &mut self.http {
            http.end.check()?;
            if let Some(result) = &http.result {
                return result.clone();
            }
            let end = Arc::clone(&http.end);
            let cancel = http.cancel.clone();
            let deadline = *http.deadline.get_or_insert_with(|| {
                tokio::time::Instant::now() + std::time::Duration::from_secs(5)
            });
            let shutdown = async {
                if end.has_terminal() {
                    // The decoder has released the read direction. Submit
                    // the upload before switching to HTTP tail validation.
                    self.finish().await?;
                    end.begin().ok_or(UdpDispatchError::Wire)?;
                    self.io.shutdown().await.map_err(Into::into)
                } else {
                    self.close_carrier().await
                }
            };
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(UdpDispatchError::Io(io::ErrorKind::Interrupted)),
                () = tokio::time::sleep_until(deadline) => Err(UdpDispatchError::Io(io::ErrorKind::TimedOut)),
                result = shutdown => result,
            };
            if let Err(UdpDispatchError::Io(kind)) = &result {
                end.fail(*kind);
            }
            if let Some(http) = &mut self.http {
                http.result = Some(result.clone());
            }
            return result;
        }
        self.close_carrier().await
    }

    async fn close_carrier(&mut self) -> Result<(), UdpDispatchError> {
        #[cfg(feature = "transport-xhttp")]
        if let Some(end) = &self.request_shutdown {
            end.cancel();
            if self.finished {
                return self.io.shutdown().await.map_err(Into::into);
            }
            return self.finish().await;
        }
        self.finish().await?;
        #[cfg(feature = "transport-legacy-http")]
        if let Some(http) = &self.http && !http.end.has_terminal() {
            // The full close owns the abandoned read half. A directional
            // finish alone must still permit a reply on this association.
            http.end.datagram_withdrawal().cancel();
        }
        #[cfg(feature = "transport-ws")]
        if self.websocket.is_some() {
            return Ok(());
        }
        self.io.shutdown().await.map_err(Into::into)
    }

    pub(super) async fn finish(&mut self) -> Result<(), UdpDispatchError> {
        #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
        if let Some(http) = &self.http {
            http.end.check()?;
        }
        if self.finished {
            return Ok(());
        }
        if self.sending {
            // A cancelled partial datagram cannot be completed. Stop the
            // heartbeat even if the reader still holds the shared carrier.
            #[cfg(feature = "transport-ws")]
            if let Some(carrier) = &self.websocket {
                carrier.stop_driver().await?;
            }
            return Err(UdpDispatchError::Wire);
        }
        #[cfg(feature = "transport-ws")]
        if let Some(carrier) = self.websocket.clone() {
            carrier.finish(self).await?;
            self.finished = true;
            return Ok(());
        }
        self.finish_body().await?;
        self.finished = true;
        Ok(())
    }

    pub(super) async fn finish_body(&mut self) -> Result<(), UdpDispatchError> {
        if self.finish_frame.is_none() {
            self.finish_frame = Some(self.encoder.finish().map_err(|_| UdpDispatchError::Wire)?);
        }
        let Some(frame) = self.finish_frame.as_deref() else {
            return Err(UdpDispatchError::Wire);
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
        #[cfg(feature = "transport-xhttp")]
        if self.request_shutdown.is_some() {
            return self.io.shutdown().await.map_err(Into::into);
        }
        #[cfg(feature = "transport-legacy-http")]
        if self.http.is_some() {
            return self.io.shutdown().await.map_err(Into::into);
        }
        self.io.flush().await?;
        Ok(())
    }
}

pub(crate) struct VmessReader<R> {
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    http_end: Option<Arc<FramedResponse>>,
    pub(super) io: R,
    pub(super) response: ClientResponse,
    facts: Arc<crate::vless_raw_state::RawSessionFacts>,
    pub(super) prefix: Vec<u8>,
    pub(super) packets: VecDeque<Vec<u8>>,
    pub(super) end: Option<UdpDispatchError>,
}
impl<R> VmessReader<R> {
    pub(super) fn new(
        io: R,
        response: ClientResponse,
        facts: Arc<crate::vless_raw_state::RawSessionFacts>,
    ) -> Self {
        Self {
            io,
            response,
            facts,
            prefix: Vec::with_capacity(MAX_VMESS_RESPONSE_HEADER),
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            http_end: None,
            packets: VecDeque::new(),
            end: None,
        }
    }

    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    pub(super) fn bind_http_response<W>(
        mut self,
        mut writer: VmessWriter<W>,
        end: Option<Arc<FramedResponse>>,
    ) -> (Self, VmessWriter<W>) {
        if let Some(end) = end {
            writer.http = Some(HttpRetirement {
                end: Arc::clone(&end),
                cancel: self.facts.cancellation.clone(),
                deadline: None,
                result: None,
            });
            self.http_end = Some(end);
        }
        (self, writer)
    }

    pub(super) fn decode_body(&mut self, input: &[u8]) -> Result<(), UdpDispatchError> {
        let decoded = self
            .response
            .decode_body(input)
            .map_err(|_| UdpDispatchError::Wire)?;
        self.packets.extend(decoded);
        if self.response.is_terminated() {
            let trailing = self.response.saw_trailing_bytes();
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            if let Some(end) = &self.http_end {
                if trailing {
                    end.fail(io::ErrorKind::InvalidData);
                }
                end.received();
            }
            if trailing {
                return Err(UdpDispatchError::Io(io::ErrorKind::InvalidData));
            }
        }
        Ok(())
    }
}
impl<R: AsyncRead + Unpin> VmessReader<R> {
    /// Cancellation safe: socket reads retain all consumed bytes in the wire
    /// decoder, and an authenticated datagram is never split across recv calls.
    pub(super) async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
        loop {
            if let Some(packet) = self.packets.pop_front() {
                return Ok(packet);
            }
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            if let Some(end) = &self.http_end {
                end.check()?;
            }
            if let Some(error) = &self.end {
                return Err(error.clone());
            }
            #[cfg(feature = "transport-legacy-http")]
            let step = if let Some(end) = self.http_end.clone() {
                tokio::select! {
                    biased;
                    () = end.datagram_withdrawal().cancelled() => {
                        Err(UdpDispatchError::Io(io::ErrorKind::ConnectionAborted))
                    }
                    result = self.advance() => result,
                }
            } else {
                self.advance().await
            };
            #[cfg(not(feature = "transport-legacy-http"))]
            let step = self.advance().await;
            if let Err(error) = step {
                self.end = Some(error);
            }
        }
    }

    pub(super) async fn advance(&mut self) -> Result<(), UdpDispatchError> {
        if self.response.header().is_none() {
            let Some(remaining) = MAX_VMESS_RESPONSE_HEADER.checked_sub(self.prefix.len()) else {
                return Err(UdpDispatchError::Wire);
            };
            if remaining == 0 {
                return Err(UdpDispatchError::Wire);
            }
            let mut input = [0; MAX_VMESS_RESPONSE_HEADER];
            let Some(read_buf) = input.get_mut(..remaining) else {
                return Err(UdpDispatchError::Wire);
            };
            let count = self.io.read(read_buf).await?;
            if count == 0 {
                return Err(vmess_eof());
            }
            let Some(received) = input.get(..count) else {
                return Err(UdpDispatchError::Wire);
            };
            self.prefix.extend_from_slice(received);
            let Some((_metadata, consumed)) = self
                .response
                .decode_header(&self.prefix)
                .map_err(|_| UdpDispatchError::Wire)?
            else {
                return Ok(());
            };
            if consumed > self.prefix.len() {
                return Err(UdpDispatchError::Wire);
            }
            // Native datagrams bypass the TCP response reader. Publish the
            // same authenticated header boundary to the carrier deadline.
            self.facts.update(|state| {
                state.response_header_bytes = consumed;
                state.response_validated_at = Some(std::time::Instant::now());
            });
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
                return Err(UdpDispatchError::Wire);
            };
            self.decode_body(received)?;
        }
        if self.response.is_terminated() {
            return Err(vmess_eof());
        }
        Ok(())
    }
}

pub(super) fn vmess_eof() -> UdpDispatchError {
    io::Error::from(io::ErrorKind::UnexpectedEof).into()
}

pub(crate) struct VlessNativeUdpReader<R> {
    pub(super) io: R,
    pub(super) prefix: Vec<u8>,
    pub(super) frame: Vec<u8>,
    pub(super) offset: usize,
    pub(super) length: Option<usize>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: bool,
}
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
impl<R: AsyncRead + Unpin> VlessNativeUdpReader<R> {
    pub(super) async fn byte(&mut self) -> Result<u8, UdpDispatchError> {
        let mut byte = [0];
        if self.io.read(&mut byte).await? == 0 {
            #[cfg(feature = "transport-mkcp")]
            if self.mkcp && self.prefix.is_empty() && self.length.is_none() {
                return Err(UdpDispatchError::MkcpEof);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let [value] = byte;
        Ok(value)
    }

    pub(super) async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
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
                    .map_err(|_| UdpDispatchError::Wire)?;
                self.frame.resize(length, 0);
                self.offset = 0;
                self.length = Some(length);
                break length;
            }
        };
        while self.offset < length {
            let Some(slot) = self.frame.get_mut(self.offset..) else {
                return Err(UdpDispatchError::Wire);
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
