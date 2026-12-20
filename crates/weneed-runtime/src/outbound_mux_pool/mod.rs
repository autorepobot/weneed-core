#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Unified forward `multiplex` outbound pool (`sing-mux` and `Mux.Cool`) and
//! forward `Command::Mux` (`Mux.Cool` + XUDP) server session demultiplexer.

use std::future::Future;
use std::io;
use std::net::IpAddr;
#[cfg(feature = "udp-relay")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(feature = "udp-relay")]
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use weneed_routing_core::{Destination as RouteDest, Host};
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Network;
use weneed_vless_wire::{Address, Destination};

use crate::TcpDispatchError;
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::socks_handshake::SocksConnectHost;
use crate::vless_raw_io::{RawReader, RawWriter};
use crate::vless_reverse::{
    MUX_OPT_DATA, MuxAddr, MuxFrame, MuxNet, MuxStatus, MuxTarget, ReverseWireError,
    encode_mux_frame,
};

const MAX_MUX_META_LEN: usize = 512;
const MUX_CHANNEL_CAP: usize = 64;
const MUX_WRITER_CAP: usize = 128;
const MUX_COOL_HARD_SESSION_CAP: u32 = 1024;
const MUX_CARRIER_KEEPALIVE: Duration = Duration::from_secs(10);

// ============================================================================
// RawReader + RawWriter AsyncRead / AsyncWrite Carrier Adapter
// ============================================================================

type CarrierReadFuture = Pin<Box<dyn Future<Output = (RawReader, io::Result<Vec<u8>>)> + Send>>;
type CarrierWriteFuture = Pin<Box<dyn Future<Output = (RawWriter, io::Result<usize>)> + Send>>;
type CarrierShutdownFuture = Pin<Box<dyn Future<Output = (RawWriter, io::Result<()>)> + Send>>;

pub(crate) struct RawMuxCarrierIo {
    reader: Option<RawReader>,
    read_fut: Option<CarrierReadFuture>,
    read_buf: Vec<u8>,
    read_off: usize,
    read_eof: bool,
    writer: Option<RawWriter>,
    write_fut: Option<CarrierWriteFuture>,
    shutdown_fut: Option<CarrierShutdownFuture>,
}

impl RawMuxCarrierIo {
    pub(crate) fn new(reader: RawReader, writer: RawWriter) -> Self {
        Self {
            reader: Some(reader),
            read_fut: None,
            read_buf: Vec::new(),
            read_off: 0,
            read_eof: false,
            writer: Some(writer),
            write_fut: None,
            shutdown_fut: None,
        }
    }
}

impl AsyncRead for RawMuxCarrierIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some(avail) = this.read_buf.get(this.read_off..)
                && !avail.is_empty()
            {
                let take = avail.len().min(buf.remaining());
                if let Some(chunk) = avail.get(..take) {
                    buf.put_slice(chunk);
                }
                this.read_off = this.read_off.saturating_add(take);
                if this.read_off >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            if this.read_fut.is_none() {
                let Some(mut reader) = this.reader.take() else {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                };
                let chunk_cap = buf.remaining().clamp(4096, 32 * 1024);
                this.read_fut = Some(Box::pin(async move {
                    let mut tmp = vec![0u8; chunk_cap];
                    let res = reader.read(&mut tmp).await.map(|n| {
                        tmp.truncate(n);
                        tmp
                    });
                    (reader, res)
                }));
            }
            let Some(fut) = &mut this.read_fut else {
                return Poll::Pending;
            };
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((reader, res)) => {
                    this.reader = Some(reader);
                    this.read_fut = None;
                    match res {
                        Ok(chunk) if chunk.is_empty() => {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Ok(chunk) => {
                            this.read_buf = chunk;
                            this.read_off = 0;
                        }
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for RawMuxCarrierIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(fut) = &mut this.write_fut {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((writer, res)) => {
                    this.writer = Some(writer);
                    this.write_fut = None;
                    return Poll::Ready(res);
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut writer) = this.writer.take() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let take = buf.len().min(32 * 1024);
        let Some(payload) = buf.get(..take).map(<[u8]>::to_vec) else {
            this.writer = Some(writer);
            return Poll::Ready(Ok(0));
        };
        let mut fut: CarrierWriteFuture = Box::pin(async move {
            let res = writer.write(&payload).await;
            (writer, res)
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => {
                this.write_fut = Some(fut);
                Poll::Pending
            }
            Poll::Ready((writer, res)) => {
                this.writer = Some(writer);
                Poll::Ready(res)
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(fut) = &mut this.write_fut {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((writer, res)) => {
                    this.writer = Some(writer);
                    this.write_fut = None;
                    return Poll::Ready(res);
                }
            }
        }
        let max_take: usize = 32 * 1024;
        let mut payload = Vec::new();
        for slice in bufs {
            let rem = max_take.saturating_sub(payload.len());
            if rem == 0 {
                break;
            }
            let take = slice.len().min(rem);
            if let Some(chunk) = slice.get(..take) {
                payload.extend_from_slice(chunk);
            }
        }
        if payload.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut writer) = this.writer.take() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let mut fut: CarrierWriteFuture = Box::pin(async move {
            let res = writer.write(&payload).await;
            (writer, res)
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => {
                this.write_fut = Some(fut);
                Poll::Pending
            }
            Poll::Ready((writer, res)) => {
                this.writer = Some(writer);
                Poll::Ready(res)
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(fut) = &mut this.write_fut {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((writer, _res)) => {
                    this.writer = Some(writer);
                    this.write_fut = None;
                }
            }
        }
        if this.shutdown_fut.is_none() {
            let Some(mut writer) = this.writer.take() else {
                return Poll::Ready(Ok(()));
            };
            this.shutdown_fut = Some(Box::pin(async move {
                let _ = writer.finish_upload().await;
                let res = writer.close_session().await;
                (writer, res)
            }));
        }
        let Some(fut) = &mut this.shutdown_fut else {
            return Poll::Ready(Ok(()));
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((writer, res)) => {
                this.writer = Some(writer);
                this.shutdown_fut = None;
                Poll::Ready(res)
            }
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for RawMuxCarrierIo {
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.writer
            .as_ref()
            .and_then(RawWriter::effective_max_plaintext)
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.writer
            .as_ref()
            .and_then(RawWriter::preferred_write_chunk)
    }
}

// ============================================================================
// Address Conversion Helpers
// ============================================================================

pub(crate) fn route_dest_to_vless(dest: &RouteDest) -> Destination {
    let address = match dest.host() {
        Host::Ip(IpAddr::V4(v4)) => Address::Ipv4(*v4),
        Host::Ip(IpAddr::V6(v6)) => Address::Ipv6(*v6),
        Host::Domain(domain) => Address::Domain(domain.as_str().to_owned()),
    };
    Destination {
        address,
        port: dest.port(),
    }
}

pub(crate) fn route_dest_to_mux_target(dest: &RouteDest, net: MuxNet) -> MuxTarget {
    let addr = match dest.host() {
        Host::Ip(IpAddr::V4(v4)) => MuxAddr::Ipv4(v4.octets()),
        Host::Ip(IpAddr::V6(v6)) => MuxAddr::Ipv6(v6.octets()),
        Host::Domain(domain) => MuxAddr::Domain(domain.as_str().to_owned()),
    };
    MuxTarget {
        net,
        port: dest.port(),
        addr,
    }
}

fn mux_addr_to_connect_host(addr: &MuxAddr) -> Result<SocksConnectHost, TcpDispatchError> {
    match addr {
        MuxAddr::Ipv4(v4) => Ok(SocksConnectHost::Ip(IpAddr::V4(std::net::Ipv4Addr::from(*v4)))),
        MuxAddr::Ipv6(v6) => Ok(SocksConnectHost::Ip(IpAddr::V6(std::net::Ipv6Addr::from(*v6)))),
        MuxAddr::Domain(dom) => weneed_routing_core::DomainName::new(dom.as_str())
            .map(|d| SocksConnectHost::Domain(d.as_str().as_bytes().to_vec().into_boxed_slice()))
            .map_err(|_| TcpDispatchError::InvalidDestination),
    }
}

fn vless_addr_to_connect_host(addr: &Address) -> Result<SocksConnectHost, TcpDispatchError> {
    match addr {
        Address::Ipv4(v4) => Ok(SocksConnectHost::Ip(IpAddr::V4(*v4))),
        Address::Ipv6(v6) => Ok(SocksConnectHost::Ip(IpAddr::V6(*v6))),
        Address::Domain(dom) => weneed_routing_core::DomainName::new(dom.as_str())
            .map(|d| SocksConnectHost::Domain(d.as_str().as_bytes().to_vec().into_boxed_slice()))
            .map_err(|_| TcpDispatchError::InvalidDestination),
    }
}

#[cfg(feature = "udp-relay")]
fn vless_dest_to_route_udp(dest: &Destination) -> Result<RouteDest, TcpDispatchError> {
    let host = match &dest.address {
        Address::Ipv4(v4) => Host::Ip(IpAddr::V4(*v4)),
        Address::Ipv6(v6) => Host::Ip(IpAddr::V6(*v6).to_canonical()),
        Address::Domain(dom) => Host::Domain(
            weneed_routing_core::DomainName::new(dom.as_str())
                .map_err(|_| TcpDispatchError::InvalidDestination)?,
        ),
    };
    Ok(RouteDest::new(Network::Udp, host, dest.port))
}

#[cfg(feature = "udp-relay")]
fn mux_target_to_route_udp(target: &MuxTarget) -> Result<RouteDest, TcpDispatchError> {
    let host = match &target.addr {
        MuxAddr::Ipv4(v4) => Host::Ip(IpAddr::V4(Ipv4Addr::from(*v4))),
        MuxAddr::Ipv6(v6) => Host::Ip(IpAddr::V6(Ipv6Addr::from(*v6)).to_canonical()),
        MuxAddr::Domain(dom) => Host::Domain(
            weneed_routing_core::DomainName::new(dom.as_str())
                .map_err(|_| TcpDispatchError::InvalidDestination)?,
        ),
    };
    Ok(RouteDest::new(Network::Udp, host, target.port))
}

#[cfg(feature = "udp-relay")]
fn random_non_zero_global_id() -> [u8; 8] {
    let rng = SystemRandom::new();
    let mut gid = [0u8; 8];
    loop {
        if rng.fill(&mut gid).is_err() {
            gid[0] = 1;
            return gid;
        }
        if gid != [0u8; 8] {
            return gid;
        }
    }
}

pub(crate) fn encode_forward_mux_frame(
    frame: &MuxFrame,
    global_id: Option<[u8; 8]>,
) -> Result<Vec<u8>, ReverseWireError> {
    let Some(gid) = global_id.filter(|g| *g != [0u8; 8]) else {
        return encode_mux_frame(frame);
    };
    let base = encode_mux_frame(frame)?;
    if base.len() < 6 {
        return Ok(base);
    }
    let Some((&len_bytes, rest)) = base.split_first_chunk::<2>() else {
        return Ok(base);
    };
    let old_meta_len = usize::from(u16::from_be_bytes(len_bytes));
    let Some((meta_body, trailing)) = rest.split_at_checked(old_meta_len) else {
        return Ok(base);
    };
    let new_meta_len = u16::try_from(old_meta_len + 8)
        .map_err(|_| ReverseWireError::MetaLengthOutOfRange(old_meta_len + 8))?;
    let mut out = Vec::with_capacity(base.len() + 8);
    out.extend_from_slice(&new_meta_len.to_be_bytes());
    out.extend_from_slice(meta_body);
    out.extend_from_slice(&gid);
    out.extend_from_slice(trailing);
    Ok(out)
}

#[derive(Clone)]
pub(crate) struct MuxWireMsg {
    frame: MuxFrame,
    global_id: Option<[u8; 8]>,
}

impl MuxWireMsg {
    const fn plain(frame: MuxFrame) -> Self {
        Self {
            frame,
            global_id: None,
        }
    }

    #[cfg(feature = "udp-relay")]
    const fn with_global_id(frame: MuxFrame, global_id: Option<[u8; 8]>) -> Self {
        Self { frame, global_id }
    }
}

// ============================================================================
// Forward `Mux.Cool` + XUDP Frame Decoder (`decode_forward_mux_frame`)
// ============================================================================

fn decode_mux_addr_port(input: &[u8], off: &mut usize) -> Result<(u16, MuxAddr), ReverseWireError> {
    let rest = input.get(*off..).ok_or(ReverseWireError::UnexpectedEof)?;
    let (&[p0, p1, atype], mut cursor) = rest
        .split_first_chunk::<3>()
        .ok_or(ReverseWireError::UnexpectedEof)?;
    let port = u16::from_be_bytes([p0, p1]);
    let start_len = rest.len();
    let addr = match atype {
        1 => {
            let (&v4, next) = cursor
                .split_first_chunk::<4>()
                .ok_or(ReverseWireError::UnexpectedEof)?;
            cursor = next;
            MuxAddr::Ipv4(v4)
        }
        2 => {
            let (&len_byte, after_len) = cursor
                .split_first()
                .ok_or(ReverseWireError::UnexpectedEof)?;
            let len = usize::from(len_byte);
            if len == 0 {
                return Err(ReverseWireError::EmptyDomain);
            }
            let (dom_bytes, next) = after_len
                .split_at_checked(len)
                .ok_or(ReverseWireError::UnexpectedEof)?;
            let domain = std::str::from_utf8(dom_bytes)
                .map_err(|_| ReverseWireError::EmptyDomain)?
                .to_owned();
            cursor = next;
            MuxAddr::Domain(domain)
        }
        3 => {
            let (&v6, next) = cursor
                .split_first_chunk::<16>()
                .ok_or(ReverseWireError::UnexpectedEof)?;
            cursor = next;
            MuxAddr::Ipv6(v6)
        }
        other => return Err(ReverseWireError::InvalidAddressType(other)),
    };
    *off = off.saturating_add(start_len.saturating_sub(cursor.len()));
    Ok((port, addr))
}

fn parse_forward_global_id(meta: &[u8], off: &mut usize) -> Result<Option<[u8; 8]>, ReverseWireError> {
    let rest = meta.get(*off..).ok_or(ReverseWireError::TrailingMetadata)?;
    if rest.is_empty() {
        return Ok(None);
    }
    if let Some((&gid, tail)) = rest.split_first_chunk::<8>()
        && tail.is_empty()
    {
        *off = meta.len();
        // All-zero GlobalID is scoped to the local connection (Mux.Cool / XUDP wire rule).
        if gid == [0u8; 8] {
            return Ok(None);
        }
        return Ok(Some(gid));
    }
    Err(ReverseWireError::TrailingMetadata)
}

pub(crate) async fn read_forward_mux_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(MuxFrame, Option<[u8; 8]>), ReverseWireError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let meta_len = usize::from(u16::from_be_bytes(len_buf));
    if !(4..=MAX_MUX_META_LEN).contains(&meta_len) {
        return Err(ReverseWireError::MetaLengthOutOfRange(meta_len));
    }
    let mut meta = vec![0u8; meta_len];
    reader.read_exact(&mut meta).await?;

    let (&[s0, s1, status_byte, opt], _) = meta
        .split_first_chunk::<4>()
        .ok_or(ReverseWireError::MetaLengthOutOfRange(meta_len))?;
    let session_id = u16::from_be_bytes([s0, s1]);
    let status = MuxStatus::from_wire(status_byte)?;
    let mut off = 4usize;

    let (target, global_id) = match status {
        MuxStatus::New => {
            let &net_byte = meta.get(off).ok_or(ReverseWireError::MissingTarget)?;
            let net = MuxNet::from_wire(net_byte)?;
            off += 1;
            let (port, addr) = decode_mux_addr_port(&meta, &mut off)?;
            let gid = parse_forward_global_id(&meta, &mut off)?;
            (Some(MuxTarget { net, port, addr }), gid)
        }
        MuxStatus::Keep => {
            // XUDP `Keep` frames carry `[net(1)][port(2)][atyp(1)][addr][optional global_id(8)]`.
            // Note that an IPv4 target without trailing GlobalID is ALSO exactly 8 bytes
            // (`1 + 2 + 1 + 4`), so we MUST attempt target decoding before treating 8 remaining
            // bytes as a bare GlobalID!
            if off == meta.len() {
                (None, None)
            } else {
                let mut probe_off = off;
                let parsed_target = meta
                    .get(probe_off)
                    .copied()
                    .and_then(|b| MuxNet::from_wire(b).ok())
                    .and_then(|net| {
                        probe_off += 1;
                        let (port, addr) = decode_mux_addr_port(&meta, &mut probe_off).ok()?;
                        let rem = meta.len().saturating_sub(probe_off);
                        if rem == 0 || rem == 8 {
                            Some((MuxTarget { net, port, addr }, probe_off))
                        } else {
                            None
                        }
                    });
                if let Some((target, next_off)) = parsed_target {
                    off = next_off;
                    let gid = parse_forward_global_id(&meta, &mut off)?;
                    (Some(target), gid)
                } else {
                    let gid = parse_forward_global_id(&meta, &mut off)?;
                    (None, gid)
                }
            }
        }
        MuxStatus::End | MuxStatus::KeepAlive => {
            if off != meta.len() {
                return Err(ReverseWireError::TrailingMetadata);
            }
            (None, None)
        }
    };

    let payload = if opt & MUX_OPT_DATA != 0 {
        let mut plen_buf = [0u8; 2];
        reader.read_exact(&mut plen_buf).await?;
        let plen = usize::from(u16::from_be_bytes(plen_buf));
        let mut data = vec![0u8; plen];
        if plen > 0 {
            reader.read_exact(&mut data).await?;
        }
        Some(data)
    } else {
        None
    };

    Ok((
        MuxFrame {
            session_id,
            status,
            opt,
            target,
            endpoints: None,
            payload,
        },
        global_id,
    ))
}

mod client;
#[cfg(feature = "udp-relay")]
mod migration;
mod pool;
mod server_mux_cool;
mod server_sing_mux;

pub(crate) use client::MuxUploadReady;
#[cfg(feature = "udp-relay")]
pub(crate) use client::{MuxUdpReader, MuxUdpWriter};
pub(crate) use pool::OutboundMuxPool;
pub(crate) use server_mux_cool::serve_inbound_forward_mux_cool_io;
#[cfg(feature = "udp-relay")]
pub(crate) use migration::MigrationOwner;
pub(crate) use server_sing_mux::serve_inbound_sing_mux_io;
