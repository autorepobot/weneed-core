// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
#[cfg(feature = "udp-relay")]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(feature = "udp-relay")]
use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "udp-relay")]
use tokio::io::{ReadHalf, WriteHalf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::DomainName;
use weneed_routing_core::{Destination, Host};

use crate::TcpDispatchError;
#[cfg(feature = "udp-relay")]
use crate::platform_network::LeasedUdpSocket;
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpDispatchError, UdpReader, UdpWriter};
use crate::vless_raw_io::OwnedRawIo;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

#[cfg(feature = "udp-relay")]
use super::MAX_UDP_FRAME;

#[cfg(feature = "udp-relay")]
pub(crate) enum SocksUdpConnectionKind {
    SingUotV2 {
        read: ReadHalf<OwnedRawIo>,
        write: WriteHalf<OwnedRawIo>,
    },
    SingUotV2Multi {
        read: ReadHalf<OwnedRawIo>,
        write: WriteHalf<OwnedRawIo>,
        fixed_addr: Vec<u8>,
    },
    SingUotV1 {
        read: ReadHalf<OwnedRawIo>,
        write: WriteHalf<OwnedRawIo>,
        fixed_addr: Vec<u8>,
    },
    Native {
        socket: Arc<LeasedUdpSocket>,
        ctrl_read: ReadHalf<OwnedRawIo>,
        _ctrl_write: WriteHalf<OwnedRawIo>,
        header: Vec<u8>,
    },
    DetourNative {
        reader: Box<weneed_protocols::udp_hooks::UdpReader>,
        writer: Box<weneed_protocols::udp_hooks::UdpWriter>,
        _stream_permit: Option<crate::connection_budget::StreamPermit>,
        ctrl_read: ReadHalf<OwnedRawIo>,
        _ctrl_write: WriteHalf<OwnedRawIo>,
        header: Vec<u8>,
    },
}

#[cfg(feature = "udp-relay")]
impl SocksUdpConnectionKind {
    pub(crate) const fn supports_multi_target(&self) -> bool {
        matches!(
            self,
            Self::Native { .. }
                | Self::DetourNative { .. }
                | Self::SingUotV1 { .. }
                | Self::SingUotV2Multi { .. }
        )
    }

    pub(crate) fn split_raw(self) -> (SocksUdpReader, SocksUdpWriter) {
        match self {
            Self::SingUotV2 { read, write } => (
                SocksUdpReader::SingUotV2 {
                    io: read,
                    prefix: Vec::new(),
                    frame: Vec::new(),
                    offset: 0,
                    length: None,
                },
                SocksUdpWriter::SingUotV2 { io: write },
            ),
            Self::SingUotV2Multi {
                read,
                write,
                fixed_addr,
            } => (
                SocksUdpReader::SingUotV2Multi {
                    reader: crate::anytls_uot::UotMultiReader::new(
                        crate::anytls_uot::TokioUotIo(read),
                    ),
                },
                SocksUdpWriter::SingUotV2Multi {
                    io: write,
                    fixed_addr,
                },
            ),
            Self::SingUotV1 {
                read,
                write,
                fixed_addr,
            } => (
                SocksUdpReader::SingUotV1 {
                    reader: crate::anytls_uot::UotMultiReader::new(
                        crate::anytls_uot::TokioUotIo(read),
                    ),
                },
                SocksUdpWriter::SingUotV1 {
                    io: write,
                    fixed_addr,
                },
            ),
            Self::Native {
                socket,
                ctrl_read,
                _ctrl_write: ctrl_write,
                header,
            } => (
                SocksUdpReader::Native {
                    socket: Arc::clone(&socket),
                    ctrl_read,
                },
                SocksUdpWriter::Native {
                    socket,
                    _ctrl_write: ctrl_write,
                    header,
                },
            ),
            Self::DetourNative {
                reader,
                writer,
                _stream_permit: stream_permit,
                ctrl_read,
                _ctrl_write: ctrl_write,
                header,
            } => (
                SocksUdpReader::DetourNative { reader, ctrl_read },
                SocksUdpWriter::DetourNative {
                    writer,
                    _stream_permit: stream_permit,
                    _ctrl_write: ctrl_write,
                    header,
                },
            ),
        }
    }

    pub(crate) fn split(self) -> (UdpReader, UdpWriter) {
        let (r, w) = self.split_raw();
        (
            UdpReader::new(Box::new(crate::udp_outbound::RuntimeUdpReader::SocksUdp(
                Box::new(r),
            ))),
            UdpWriter::new(Box::new(crate::udp_outbound::RuntimeUdpWriter::SocksUdp(
                Box::new(w),
            ))),
        )
    }
}

#[cfg(feature = "udp-relay")]
pub(crate) enum SocksUdpReader {
    SingUotV2 {
        io: ReadHalf<OwnedRawIo>,
        prefix: Vec<u8>,
        frame: Vec<u8>,
        offset: usize,
        length: Option<usize>,
    },
    SingUotV2Multi {
        reader: crate::anytls_uot::UotMultiReader<
            crate::anytls_uot::TokioUotIo<ReadHalf<OwnedRawIo>>,
        >,
    },
    SingUotV1 {
        reader: crate::anytls_uot::UotMultiReader<
            crate::anytls_uot::TokioUotIo<ReadHalf<OwnedRawIo>>,
        >,
    },
    Native {
        socket: Arc<LeasedUdpSocket>,
        ctrl_read: ReadHalf<OwnedRawIo>,
    },
    DetourNative {
        reader: Box<weneed_protocols::udp_hooks::UdpReader>,
        ctrl_read: ReadHalf<OwnedRawIo>,
    },
}

#[cfg(feature = "udp-relay")]
async fn recv_sing_uot_v2_frame(
    io: &mut ReadHalf<OwnedRawIo>,
    prefix: &mut Vec<u8>,
    frame: &mut Vec<u8>,
    offset: &mut usize,
    length: &mut Option<usize>,
) -> Result<Vec<u8>, UdpDispatchError> {
    let target_len = loop {
        if let Some(len) = *length {
            break len;
        }
        let mut byte = [0u8; 1];
        if io.read(&mut byte).await? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        prefix.push(byte[0]);
        if let Some(&len_bytes) = prefix.first_chunk::<2>() {
            let len = usize::from(u16::from_be_bytes(len_bytes));
            prefix.clear();
            frame.try_reserve_exact(len).map_err(|_| UdpDispatchError::Wire)?;
            frame.resize(len, 0);
            *offset = 0;
            *length = Some(len);
        }
    };
    while *offset < target_len {
        let Some(dst) = frame.get_mut(*offset..) else {
            return Err(UdpDispatchError::Wire);
        };
        let n = io.read(dst).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        *offset = offset.saturating_add(n);
    }
    *length = None;
    Ok(std::mem::take(frame))
}

#[cfg(feature = "udp-relay")]
impl SocksUdpReader {
    pub(crate) async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
        match self {
            Self::SingUotV2 {
                io,
                prefix,
                frame,
                offset,
                length,
            } => recv_sing_uot_v2_frame(io, prefix, frame, offset, length).await,
            Self::SingUotV2Multi { reader } | Self::SingUotV1 { reader } => reader
                .recv()
                .await
                .map(|(_, payload)| payload)
                .map_err(Into::into),
            Self::Native {
                socket, ctrl_read, ..
            } => {
                let mut buf = vec![0u8; MAX_UDP_FRAME + 320];
                let mut ctrl_buf = [0u8; 64];
                loop {
                    tokio::select! {
                        biased;
                        res = ctrl_read.read(&mut ctrl_buf) => match res {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                            Ok(_) => {}
                            Err(err) => return Err(UdpDispatchError::Io(err.kind())),
                        },
                        res = socket.recv(&mut buf) => {
                            let n = res?;
                            let Some(datagram) = buf.get(..n) else {
                                return Err(UdpDispatchError::Wire);
                            };
                            if let Some(payload_offset) = parse_socks5_udp_header(datagram)? {
                                let Some(payload) = datagram.get(payload_offset..) else {
                                    return Err(UdpDispatchError::Wire);
                                };
                                return Ok(payload.to_vec());
                            }
                            // Drop FRAG != 0 and continue reading.
                        }
                    }
                }
            }
            Self::DetourNative { reader, ctrl_read } => {
                let mut ctrl_buf = [0u8; 64];
                loop {
                    tokio::select! {
                        biased;
                        res = ctrl_read.read(&mut ctrl_buf) => match res {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                            Ok(_) => {}
                            Err(err) => return Err(UdpDispatchError::Io(err.kind())),
                        },
                        res = Box::pin(reader.recv()) => {
                            let pkt = res?;
                            if let Some(payload_offset) = parse_socks5_udp_header(&pkt)? {
                                let Some(payload) = pkt.get(payload_offset..) else {
                                    return Err(UdpDispatchError::Wire);
                                };
                                return Ok(payload.to_vec());
                            }
                            // Drop FRAG != 0 and continue reading.
                        }
                    }
                }
            }
        }
    }

    /// Receives one packet preserving the exact decoded SOCKS5/`UoT` reply address.
    pub(crate) async fn recv_with_addr(&mut self) -> Result<(Destination, Vec<u8>), UdpDispatchError> {
        match self {
            Self::SingUotV2Multi { reader } | Self::SingUotV1 { reader } => {
                reader.recv().await.map_err(Into::into)
            }
            Self::Native {
                socket, ctrl_read, ..
            } => {
                let mut buf = vec![0u8; MAX_UDP_FRAME + 320];
                let mut ctrl_buf = [0u8; 64];
                loop {
                    tokio::select! {
                        biased;
                        res = ctrl_read.read(&mut ctrl_buf) => match res {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                            Ok(_) => {}
                            Err(err) => return Err(UdpDispatchError::Io(err.kind())),
                        },
                        res = socket.recv(&mut buf) => {
                            let n = res?;
                            let Some(datagram) = buf.get(..n) else {
                                return Err(UdpDispatchError::Wire);
                            };
                            if let Some((dest, payload_offset)) = parse_socks5_udp_header_with_dest(datagram)? {
                                let Some(payload) = datagram.get(payload_offset..) else {
                                    return Err(UdpDispatchError::Wire);
                                };
                                return Ok((dest, payload.to_vec()));
                            }
                        }
                    }
                }
            }
            Self::DetourNative { reader, ctrl_read } => {
                let mut ctrl_buf = [0u8; 64];
                loop {
                    tokio::select! {
                        biased;
                        res = ctrl_read.read(&mut ctrl_buf) => match res {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                            Ok(_) => {}
                            Err(err) => return Err(UdpDispatchError::Io(err.kind())),
                        },
                        res = Box::pin(reader.recv()) => {
                            let pkt = res?;
                            if let Some((dest, payload_offset)) = parse_socks5_udp_header_with_dest(&pkt)? {
                                let Some(payload) = pkt.get(payload_offset..) else {
                                    return Err(UdpDispatchError::Wire);
                                };
                                return Ok((dest, payload.to_vec()));
                            }
                        }
                    }
                }
            }
            Self::SingUotV2 { .. } => Err(UdpDispatchError::Unsupported),
        }
    }
}

#[cfg(feature = "udp-relay")]
pub(crate) enum SocksUdpWriter {
    SingUotV2 {
        io: WriteHalf<OwnedRawIo>,
    },
    SingUotV2Multi {
        io: WriteHalf<OwnedRawIo>,
        fixed_addr: Vec<u8>,
    },
    SingUotV1 {
        io: WriteHalf<OwnedRawIo>,
        fixed_addr: Vec<u8>,
    },
    Native {
        socket: Arc<LeasedUdpSocket>,
        _ctrl_write: WriteHalf<OwnedRawIo>,
        header: Vec<u8>,
    },
    DetourNative {
        writer: Box<weneed_protocols::udp_hooks::UdpWriter>,
        _stream_permit: Option<crate::connection_budget::StreamPermit>,
        _ctrl_write: WriteHalf<OwnedRawIo>,
        header: Vec<u8>,
    },
}

#[cfg(feature = "udp-relay")]
impl SocksUdpWriter {
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        let Ok(len_u16) = u16::try_from(payload.len()) else {
            return Err(UdpDispatchError::Wire);
        };
        match self {
            Self::SingUotV2 { io } => {
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&len_u16.to_be_bytes());
                frame.extend_from_slice(payload);
                io.write_all(&frame).await?;
                io.flush().await?;
                Ok(())
            }
            Self::SingUotV2Multi { io, fixed_addr } | Self::SingUotV1 { io, fixed_addr } => {
                let mut frame = Vec::with_capacity(fixed_addr.len() + 2 + payload.len());
                frame.extend_from_slice(fixed_addr);
                frame.extend_from_slice(&len_u16.to_be_bytes());
                frame.extend_from_slice(payload);
                io.write_all(&frame).await?;
                io.flush().await?;
                Ok(())
            }
            Self::Native { socket, header, .. } => {
                let mut pkt = Vec::with_capacity(header.len() + payload.len());
                pkt.extend_from_slice(header);
                pkt.extend_from_slice(payload);
                let count = socket.send(&pkt).await?;
                if count != pkt.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                Ok(())
            }
            Self::DetourNative { writer, header, .. } => {
                let mut pkt = Vec::with_capacity(header.len() + payload.len());
                pkt.extend_from_slice(header);
                pkt.extend_from_slice(payload);
                Box::pin(writer.send(&pkt)).await
            }
        }
    }

    /// Sends one packet addressed to an arbitrary `target` over a shared multi-target
    /// SOCKS5 / `UoT` v1 association.
    pub(crate) async fn send_to(
        &mut self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        let Ok(len_u16) = u16::try_from(payload.len()) else {
            return Err(UdpDispatchError::Wire);
        };
        match self {
            Self::SingUotV2Multi { io, .. } | Self::SingUotV1 { io, .. } => {
                let mut frame = Vec::with_capacity(64 + 2 + payload.len());
                encode_uot_v1_dest(&mut frame, target.host(), target.port())
                    .map_err(|()| UdpDispatchError::Wire)?;
                frame.extend_from_slice(&len_u16.to_be_bytes());
                frame.extend_from_slice(payload);
                io.write_all(&frame).await?;
                io.flush().await?;
                Ok(())
            }
            Self::Native { socket, .. } => {
                let mut pkt = Vec::with_capacity(32 + payload.len());
                pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                encode_socks5_dest(&mut pkt, target.host(), target.port())
                    .map_err(|()| UdpDispatchError::Wire)?;
                pkt.extend_from_slice(payload);
                let count = socket.send(&pkt).await?;
                if count != pkt.len() {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                Ok(())
            }
            Self::DetourNative { writer, .. } => {
                let mut pkt = Vec::with_capacity(32 + payload.len());
                pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                encode_socks5_dest(&mut pkt, target.host(), target.port())
                    .map_err(|()| UdpDispatchError::Wire)?;
                pkt.extend_from_slice(payload);
                Box::pin(writer.send(&pkt)).await
            }
            Self::SingUotV2 { .. } => Err(UdpDispatchError::Unsupported),
        }
    }

    pub(crate) async fn finish_association(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::DetourNative { writer, _ctrl_write: control, .. } => {
                let data = writer.finish_association().await;
                if data.as_ref().is_err_and(UdpDispatchError::revoked) {
                    return data;
                }
                // A non-revocation data failure still releases the SOCKS
                // control connection. Do not let cleanup replace that error.
                let released = weneed_protocols::udp_hooks::bounded_retirement(async {
                    control.shutdown().await.map_err(Into::into)
                }).await;
                return data.and(released);
            }
            Self::Native { _ctrl_write: control, .. } => control.shutdown().await?,
            Self::SingUotV2 { io }
            | Self::SingUotV2Multi { io, .. }
            | Self::SingUotV1 { io, .. } => io.shutdown().await?,
        }
        Ok(())
    }

    pub(crate) async fn finish(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::SingUotV2 { io }
            | Self::SingUotV2Multi { io, .. }
            | Self::SingUotV1 { io, .. } => {
                io.flush().await?;
                Ok(())
            }
            Self::Native { .. } => Ok(()),
            Self::DetourNative { writer, .. } => Box::pin(writer.finish()).await,
        }
    }
}

#[cfg(feature = "udp-relay")]
pub(super) fn parse_socks5_udp_header(pkt: &[u8]) -> Result<Option<usize>, UdpDispatchError> {
    Ok(parse_socks5_udp_header_with_dest(pkt)?.map(|(_, offset)| offset))
}

#[cfg(feature = "udp-relay")]
pub(super) fn parse_socks5_udp_header_with_dest(
    pkt: &[u8],
) -> Result<Option<(Destination, usize)>, UdpDispatchError> {
    let Some((&[rsv0, rsv1, frag, atyp], rest)) = pkt.split_first_chunk::<4>() else {
        return Err(UdpDispatchError::Wire);
    };
    if rsv0 != 0 || rsv1 != 0 {
        return Err(UdpDispatchError::Wire);
    }
    if frag != 0 {
        // RFC 1928 FRAG != 0 is unsupported; drop datagram.
        return Ok(None);
    }
    let (host, after_addr, payload_offset) = match atyp {
        0x01 => {
            let Some((&v4, tail)) = rest.split_first_chunk::<4>() else {
                return Err(UdpDispatchError::Wire);
            };
            (Host::Ip(IpAddr::V4(Ipv4Addr::from(v4))), tail, 10)
        }
        0x04 => {
            let Some((&v6, tail)) = rest.split_first_chunk::<16>() else {
                return Err(UdpDispatchError::Wire);
            };
            (
                Host::Ip(IpAddr::V6(Ipv6Addr::from(v6)).to_canonical()),
                tail,
                22,
            )
        }
        0x03 => {
            let Some((&len_byte, after_len)) = rest.split_first() else {
                return Err(UdpDispatchError::Wire);
            };
            let len = usize::from(len_byte);
            let Some((dom_bytes, tail)) = after_len.split_at_checked(len) else {
                return Err(UdpDispatchError::Wire);
            };
            let text = std::str::from_utf8(dom_bytes).map_err(|_| UdpDispatchError::Wire)?;
            let domain = DomainName::new(text.to_owned()).map_err(|_| UdpDispatchError::Wire)?;
            (Host::Domain(domain), tail, 5 + len + 2)
        }
        _ => return Err(UdpDispatchError::Wire),
    };
    let Some((&port_bytes, _)) = after_addr.split_first_chunk::<2>() else {
        return Err(UdpDispatchError::Wire);
    };
    let port = u16::from_be_bytes(port_bytes);
    Ok(Some((
        Destination::new(weneed_routing_core::Network::Udp, host, port),
        payload_offset,
    )))
}

#[cfg(feature = "udp-relay")]
pub(super) fn map_raw_failure_to_tun_udp(failure: VlessRawFailure) -> UdpDispatchError {
    match failure.kind {
        Kind::Cancelled => UdpDispatchError::Dispatch(TcpDispatchError::Cancelled),
        Kind::Deadline => UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded),
        Kind::Platform(err) => UdpDispatchError::Platform(err),
        Kind::Io(kind) => UdpDispatchError::Io(kind),
        _ => UdpDispatchError::Wire,
    }
}

pub(super) fn is_socks4a_sentinel_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] != 0
}

pub(super) fn reject_socks4a_sentinel_target(target: &Destination) -> Result<(), VlessRawFailure> {
    if let Host::Ip(ip) = target.host()
        && let IpAddr::V4(v4) = ip.to_canonical()
        && is_socks4a_sentinel_v4(v4)
    {
        return Err(VlessRawFailure::new(
            Phase::RequestHeader,
            Kind::Io(io::ErrorKind::InvalidInput),
        ));
    }
    Ok(())
}

pub(super) fn encode_socks5_dest(out: &mut Vec<u8>, host: &Host, port: u16) -> Result<(), ()> {
    match host {
        Host::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        },
        Host::Domain(domain) => {
            let bytes = domain.as_str().as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| ())?;
            if len == 0 {
                return Err(());
            }
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

#[cfg(feature = "udp-relay")]
pub(super) fn encode_uot_v1_dest(out: &mut Vec<u8>, host: &Host, port: u16) -> Result<(), ()> {
    match host {
        Host::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => {
                out.push(0x00);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x01);
                out.extend_from_slice(&v6.octets());
            }
        },
        Host::Domain(domain) => {
            let bytes = domain.as_str().as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| ())?;
            if len == 0 {
                return Err(());
            }
            out.push(0x02);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

pub(super) fn map_dispatch_deadline(err: TcpDispatchError) -> VlessRawFailure {
    match err {
        TcpDispatchError::Cancelled => VlessRawFailure::new(Phase::Connect, Kind::Cancelled),
        TcpDispatchError::DeadlineExceeded => VlessRawFailure::new(Phase::Connect, Kind::Deadline),
        _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
    }
}

pub(super) async fn write_all_deadline(
    io: &mut OwnedRawIo,
    bytes: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
    phase: Phase,
) -> Result<(), VlessRawFailure> {
    let fut = async {
        io.write_all(bytes).await?;
        io.flush().await
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(VlessRawFailure::new(phase, Kind::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(phase, Kind::Deadline)),
        res = fut => res.map_err(|err| VlessRawFailure::io(phase, &err)),
    }
}

pub(super) async fn read_exact_deadline(
    io: &mut OwnedRawIo,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
    phase: Phase,
) -> Result<(), VlessRawFailure> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(VlessRawFailure::new(phase, Kind::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(phase, Kind::Deadline)),
        res = io.read_exact(buf) => res.map(|_| ()).map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                VlessRawFailure::new(phase, Kind::HandshakeEof)
            } else {
                VlessRawFailure::io(phase, &err)
            }
        }),
    }
}

/// Maps `VlessRawFailure` from an HTTP or SOCKS outbound into `TcpDispatchError`.
pub(crate) fn map_proxy_failure_to_dispatch(failure: VlessRawFailure) -> TcpDispatchError {
    match failure.kind {
        Kind::Cancelled => TcpDispatchError::Cancelled,
        Kind::Deadline => TcpDispatchError::DeadlineExceeded,
        Kind::Platform(err) => TcpDispatchError::Platform(err),
        Kind::Io(io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::HostUnreachable) => {
            TcpDispatchError::InvalidDestination
        }
        Kind::Io(kind) => TcpDispatchError::SessionPreparation { kind },
        Kind::Authentication | Kind::WebPkiFallback => TcpDispatchError::SessionPreparation {
            kind: io::ErrorKind::PermissionDenied,
        },
        Kind::HandshakeEof | Kind::HandshakeStalled => TcpDispatchError::SessionPreparation {
            kind: io::ErrorKind::UnexpectedEof,
        },
        Kind::ProtocolVersion | Kind::Tls | Kind::TlsCertificate | Kind::TlsAlert(_)
        | Kind::TlsDecryption | Kind::TlsProtocol | Kind::TlsMissingCloseNotify
        | Kind::TlsTruncatedRecord => TcpDispatchError::SessionPreparation {
            kind: io::ErrorKind::InvalidData,
        },
        _ => TcpDispatchError::SessionPreparation {
            kind: io::ErrorKind::Other,
        },
    }
}
