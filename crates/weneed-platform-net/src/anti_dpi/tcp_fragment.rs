// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `TcpStream` wrapper applying fail-closed pre-ClientHello `tlsSpoof` injection and
//! `tcpFragment` (`tlsSni`, `tlsHello`, `tcpSegment`) splitting.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use weneed_routing_core::{InclusiveRangeU64, TcpFragmentMode, TcpFragmentPlan, TlsSpoofPlan};

use super::sample_range_u64;
use super::tls_spoof::{
    TcpSpoofBindContext, extract_tls_client_hello_sni, inject_pre_hello_spoof_with_netns,
};

const CONNECTED_TCP_EGRESS_CAP: usize = 2048;

pub(crate) struct ConnectedTcpEgressRecord {
    pub(crate) bind_interface: Option<Box<str>>,
    pub(crate) netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    pub(crate) netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

type ConnectedTcpKey = (SocketAddr, SocketAddr);

fn connected_tcp_egress_table() -> &'static Mutex<VecDeque<(ConnectedTcpKey, ConnectedTcpEgressRecord)>> {
    static TABLE: OnceLock<Mutex<VecDeque<(ConnectedTcpKey, ConnectedTcpEgressRecord)>>> =
        OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(std::net::IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
    }
}

fn canonical_socket_key(local: SocketAddr, peer: SocketAddr) -> ConnectedTcpKey {
    (canonicalize_addr(local), canonicalize_addr(peer))
}

pub(crate) fn record_connected_tcp_egress(
    local: SocketAddr,
    peer: SocketAddr,
    record: ConnectedTcpEgressRecord,
) {
    let key = canonical_socket_key(local, peer);
    let mut guard = connected_tcp_egress_table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
        let _ = guard.remove(pos);
    }
    while guard.len() >= CONNECTED_TCP_EGRESS_CAP {
        let _ = guard.pop_front();
    }
    guard.push_back((key, record));
}

fn take_connected_tcp_egress(
    local: SocketAddr,
    peer: SocketAddr,
) -> Option<ConnectedTcpEgressRecord> {
    let key = canonical_socket_key(local, peer);
    let mut guard = connected_tcp_egress_table()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pos = guard.iter().rposition(|(k, _)| *k == key)?;
    guard.remove(pos).map(|(_, record)| record)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AntiDpiTcpConfig {
    pub fragment: Option<TcpFragmentPlan>,
    pub tls_spoof: Option<TlsSpoofPlan>,
    pub is_direct: bool,
    pub spoof_bind: TcpSpoofBindContext,
}

type WriteTaskFuture = Pin<Box<dyn Future<Output = (OwnedWriteHalf, io::Result<()>)> + Send>>;

pub struct AntiDpiTcpStream {
    read_half: OwnedReadHalf,
    write_half: Option<OwnedWriteHalf>,
    cfg: AntiDpiTcpConfig,
    #[cfg(target_os = "linux")]
    netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
    write_index: u64,
    in_flight: Option<(WriteTaskFuture, usize)>,
}

impl AntiDpiTcpStream {
    pub fn new(stream: TcpStream, mut cfg: AntiDpiTcpConfig) -> Self {
        #[cfg(target_os = "linux")]
        let mut netns_handle = None;
        if let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr())
            && let Some(record) = take_connected_tcp_egress(local, peer)
        {
            // Preserve the exact dynamically resolved egress interface and netns actually bound
            // onto this TCP socket (from `networkSelection` / `autoDetectInterface` / `bindInterface` / `netns`).
            cfg.spoof_bind.bind_interface = record.bind_interface;
            #[cfg(target_os = "linux")]
            if record.netns_name.is_some() || record.netns_handle.is_some() {
                cfg.spoof_bind.netns = record.netns_name;
                netns_handle = record.netns_handle;
            }
            #[cfg(not(target_os = "linux"))]
            if record.netns_name.is_some() {
                cfg.spoof_bind.netns = record.netns_name;
            }
        }
        let (read_half, write_half) = stream.into_split();
        Self {
            read_half,
            write_half: Some(write_half),
            cfg,
            #[cfg(target_os = "linux")]
            netns_handle,
            write_index: 0,
            in_flight: None,
        }
    }

    #[must_use]
    pub const fn spoof_bind_context(&self) -> &TcpSpoofBindContext {
        &self.cfg.spoof_bind
    }

    fn needs_async_intercept(&self, next_write_idx: u64) -> bool {
        if next_write_idx == 1 && self.cfg.tls_spoof.as_ref().is_some_and(|s| s.enabled) {
            return true;
        }
        let Some(frag) = self.cfg.fragment.as_ref().filter(|f| f.enabled) else {
            return false;
        };
        match &frag.mode {
            TcpFragmentMode::TlsSni { .. } | TcpFragmentMode::TlsHello { .. } => next_write_idx == 1,
            TcpFragmentMode::TcpSegment { packets, .. } => {
                next_write_idx >= packets.min.max(1) && next_write_idx <= packets.max
            }
        }
    }

    /// Returns the local socket address of the underlying TCP stream.
    ///
    /// # Errors
    /// Propagates any OS error from `TcpStream::local_addr`.
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.read_half.as_ref().local_addr()
    }

    /// Returns the remote peer socket address of the underlying TCP stream.
    ///
    /// # Errors
    /// Propagates any OS error from `TcpStream::peer_addr`.
    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.read_half.as_ref().peer_addr()
    }

    #[must_use]
    pub fn as_tcp_stream(&self) -> &TcpStream {
        self.read_half.as_ref()
    }

    #[must_use]
    pub fn blocks_post_handshake_ktls(&self) -> bool {
        self.in_flight.is_some()
            || self.cfg.fragment.as_ref().is_some_and(|frag| {
                frag.enabled
                    && matches!(
                        &frag.mode,
                        TcpFragmentMode::TcpSegment { packets, .. } if packets.max > 1
                    )
            })
    }
}

impl MaybeAntiDpiTcpStream {
    /// Returns a reference to the underlying connected [`TcpStream`], or `None` if this is a
    /// deferred TFO stream whose OS connect has not completed yet.
    #[must_use]
    pub fn connected_tcp_stream(&self) -> Option<&TcpStream> {
        match self {
            Self::Plain(stream) => Some(stream),
            Self::AntiDpi(stream) => Some(stream.as_tcp_stream()),
            Self::Tfo(stream) => stream.as_tcp_stream(),
        }
    }

    #[must_use]
    pub fn blocks_post_handshake_ktls(&self) -> bool {
        match self {
            Self::Plain(_) | Self::Tfo(_) => false,
            Self::AntiDpi(stream) => stream.blocks_post_handshake_ktls(),
        }
    }

    #[must_use]
    pub fn spoof_bind_context(&self) -> Option<&TcpSpoofBindContext> {
        match self {
            Self::Plain(_) | Self::Tfo(_) => None,
            Self::AntiDpi(stream) => Some(stream.spoof_bind_context()),
        }
    }

    #[must_use]
    pub fn used_tfo_syn_data(&self) -> bool {
        match self {
            Self::Plain(_) | Self::AntiDpi(_) => false,
            Self::Tfo(stream) => stream.used_tfo_syn_data(),
        }
    }
}

pub enum MaybeAntiDpiTcpStream {
    Plain(TcpStream),
    AntiDpi(Box<AntiDpiTcpStream>),
    Tfo(Box<crate::platform_network::DeferredTfoTcpStream>),
}

impl MaybeAntiDpiTcpStream {
    pub fn wrap(stream: TcpStream, cfg: Option<AntiDpiTcpConfig>) -> Self {
        match cfg {
            Some(cfg) => Self::AntiDpi(Box::new(AntiDpiTcpStream::new(stream, cfg))),
            None => Self::Plain(stream),
        }
    }

    #[must_use]
    pub fn wrap_platform(
        stream: crate::platform_network::PlatformTcpStream,
        cfg: Option<AntiDpiTcpConfig>,
    ) -> Self {
        match stream {
            crate::platform_network::PlatformTcpStream::Connected(tcp) => Self::wrap(tcp, cfg),
            crate::platform_network::PlatformTcpStream::DeferredTfo(tfo) => Self::Tfo(tfo),
        }
    }

    /// Returns the local socket address of the underlying TCP stream.
    ///
    /// # Errors
    /// Propagates any OS error from `TcpStream::local_addr`.
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::Plain(stream) => stream.local_addr(),
            Self::AntiDpi(stream) => stream.local_addr(),
            Self::Tfo(stream) => stream.local_addr(),
        }
    }

    /// Returns the remote peer socket address of the underlying TCP stream.
    ///
    /// # Errors
    /// Propagates any OS error from `TcpStream::peer_addr`.
    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::AntiDpi(stream) => stream.peer_addr(),
            Self::Tfo(stream) => stream.peer_addr(),
        }
    }
}

impl AsyncRead for MaybeAntiDpiTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::AntiDpi(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Tfo(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeAntiDpiTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::AntiDpi(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Tfo(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::AntiDpi(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            Self::Tfo(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::AntiDpi(stream) => stream.is_write_vectored(),
            Self::Tfo(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::AntiDpi(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Tfo(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::AntiDpi(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Tfo(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl crate::RecordPlaintextBudget for MaybeAntiDpiTcpStream {}

fn query_tcp_unacked_bytes(stream: &TcpStream) -> Option<u32> {
    #[cfg(not(windows))]
    {
        use std::os::fd::AsRawFd as _;
        weneed_network_source::query_tcp_unacked_bytes_fd(stream.as_raw_fd())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket as _;
        weneed_network_source::query_tcp_unacked_bytes_socket(stream.as_socket())
    }
}

async fn wait_for_tcp_ack_or_fallback(stream: &TcpStream, fallback_ms: u64) {
    let started = Instant::now();
    let fallback = Duration::from_millis(fallback_ms.max(1));
    let deadline = started + fallback;
    loop {
        match query_tcp_unacked_bytes(stream) {
            None => {
                tokio::time::sleep(fallback).await;
                return;
            }
            Some(0) => {
                let elapsed = started.elapsed();
                if elapsed <= Duration::from_millis(20) {
                    let rem = fallback.saturating_sub(elapsed);
                    if !rem.is_zero() {
                        tokio::time::sleep(rem).await;
                    }
                }
                return;
            }
            Some(_) => {
                if Instant::now() >= deadline {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
}

fn sequence_entry(seq: &[InclusiveRangeU64], step_idx: usize) -> InclusiveRangeU64 {
    seq.get(step_idx)
        .copied()
        .or_else(|| seq.last().copied())
        .unwrap_or(InclusiveRangeU64::fixed(1))
}

async fn write_tls_records_sequence(
    writer: &mut OwnedWriteHalf,
    buf: &[u8],
    length_seq: &[InclusiveRangeU64],
    interval_seq: &[InclusiveRangeU64],
    max_splits: InclusiveRangeU64,
) -> io::Result<()> {
    let Some(([_, ver_major, ver_minor, _, _], mut rest)) = buf.split_first_chunk::<5>() else {
        writer.write_all(buf).await?;
        return writer.flush().await;
    };
    let limit = usize::try_from(sample_range_u64(max_splits)).unwrap_or(usize::MAX);
    let mut part_idx = 0_usize;

    while !rest.is_empty() {
        let len = if limit > 0 && part_idx >= limit {
            rest.len().min(usize::from(u16::MAX))
        } else {
            let sampled = usize::try_from(sample_range_u64(sequence_entry(length_seq, part_idx)))
                .unwrap_or(usize::MAX)
                .clamp(1, usize::from(u16::MAX));
            sampled.min(rest.len())
        };
        let Some((chunk, tail)) = rest.split_at_checked(len) else {
            break;
        };
        let Ok(chunk_len) = u16::try_from(chunk.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS fragment exceeds u16 record length",
            ));
        };
        let mut record = Vec::with_capacity(5 + chunk.len());
        record.extend_from_slice(&[0x16, *ver_major, *ver_minor]);
        record.extend_from_slice(&chunk_len.to_be_bytes());
        record.extend_from_slice(chunk);
        writer.write_all(&record).await?;
        writer.flush().await?;
        rest = tail;
        if !rest.is_empty() {
            let delay_ms = sample_range_u64(sequence_entry(interval_seq, part_idx));
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        part_idx += 1;
    }
    Ok(())
}

async fn write_raw_segment_sequence(
    writer: &mut OwnedWriteHalf,
    buf: &[u8],
    length_seq: &[InclusiveRangeU64],
    interval_seq: &[InclusiveRangeU64],
    max_splits: InclusiveRangeU64,
) -> io::Result<()> {
    let limit = usize::try_from(sample_range_u64(max_splits)).unwrap_or(usize::MAX);
    let mut rest = buf;
    let mut part_idx = 0_usize;

    while !rest.is_empty() {
        let len = if limit > 0 && part_idx >= limit {
            rest.len()
        } else {
            let sampled = usize::try_from(sample_range_u64(sequence_entry(length_seq, part_idx)))
                .unwrap_or(usize::MAX)
                .max(1);
            sampled.min(rest.len())
        };
        let Some((chunk, tail)) = rest.split_at_checked(len) else {
            break;
        };
        writer.write_all(chunk).await?;
        writer.flush().await?;
        rest = tail;
        if !rest.is_empty() {
            let delay_ms = sample_range_u64(sequence_entry(interval_seq, part_idx));
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        part_idx += 1;
    }
    Ok(())
}

async fn write_tls_sni_fragment(
    writer: &mut OwnedWriteHalf,
    buf: &[u8],
    split_packet: bool,
    split_record: bool,
    ack_fallback_ms: u64,
) -> io::Result<()> {
    let Some((sni_start, sni_end, _)) = extract_tls_client_hello_sni(buf) else {
        writer.write_all(buf).await?;
        return writer.flush().await;
    };
    let split_at = if sni_end - sni_start >= 2 {
        sni_start.midpoint(sni_end)
    } else {
        sni_start + 1
    };
    if split_at <= 5 || split_at >= buf.len() {
        writer.write_all(buf).await?;
        return writer.flush().await;
    }
    if split_record {
        let (Some(&[_, ver_major, ver_minor]), Some(first_body), Some(second_body)) = (
            buf.first_chunk::<3>(),
            buf.get(5..split_at),
            buf.get(split_at..),
        ) else {
            writer.write_all(buf).await?;
            return writer.flush().await;
        };
        let (Ok(first_len), Ok(second_len)) = (
            u16::try_from(first_body.len()),
            u16::try_from(second_body.len()),
        ) else {
            writer.write_all(buf).await?;
            return writer.flush().await;
        };
        let mut rec1 = Vec::with_capacity(5 + first_body.len());
        rec1.extend_from_slice(&[0x16, ver_major, ver_minor]);
        rec1.extend_from_slice(&first_len.to_be_bytes());
        rec1.extend_from_slice(first_body);

        let mut rec2 = Vec::with_capacity(5 + second_body.len());
        rec2.extend_from_slice(&[0x16, ver_major, ver_minor]);
        rec2.extend_from_slice(&second_len.to_be_bytes());
        rec2.extend_from_slice(second_body);

        if split_packet {
            writer.write_all(&rec1).await?;
            writer.flush().await?;
            wait_for_tcp_ack_or_fallback(writer.as_ref(), ack_fallback_ms).await;
            writer.write_all(&rec2).await?;
            writer.flush().await
        } else {
            rec1.extend_from_slice(&rec2);
            writer.write_all(&rec1).await?;
            writer.flush().await
        }
    } else if split_packet && let Some((first_pkt, second_pkt)) = buf.split_at_checked(split_at) {
        writer.write_all(first_pkt).await?;
        writer.flush().await?;
        wait_for_tcp_ack_or_fallback(writer.as_ref(), ack_fallback_ms).await;
        writer.write_all(second_pkt).await?;
        writer.flush().await
    } else {
        writer.write_all(buf).await?;
        writer.flush().await
    }
}

async fn execute_anti_dpi_write(
    mut writer: OwnedWriteHalf,
    buf: Vec<u8>,
    cfg: AntiDpiTcpConfig,
    #[cfg(target_os = "linux")] netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
    write_idx: u64,
) -> (OwnedWriteHalf, io::Result<()>) {
    let res = async {
        if write_idx == 1
            && let Some(spoof) = cfg.tls_spoof.as_ref()
            && spoof.enabled
        {
            inject_pre_hello_spoof_with_netns(
                writer.as_ref(),
                spoof,
                cfg.is_direct,
                &buf,
                &cfg.spoof_bind,
                #[cfg(target_os = "linux")]
                netns_handle.as_deref(),
            )?;
        }

        let Some(frag) = cfg.fragment.as_ref().filter(|f| f.enabled) else {
            writer.write_all(&buf).await?;
            return writer.flush().await;
        };

        match &frag.mode {
            TcpFragmentMode::TlsSni {
                split_packet,
                split_record,
                ack_fallback_ms,
            } => {
                write_tls_sni_fragment(
                    &mut writer,
                    &buf,
                    *split_packet,
                    *split_record,
                    *ack_fallback_ms,
                )
                .await
            }
            TcpFragmentMode::TlsHello {
                length_sequence_bytes,
                interval_sequence_ms,
                max_splits,
            } => {
                if matches!(buf.first_chunk::<6>(), Some([0x16, 0x03, _, _, _, 0x01])) {
                    write_tls_records_sequence(
                        &mut writer,
                        &buf,
                        length_sequence_bytes,
                        interval_sequence_ms,
                        *max_splits,
                    )
                    .await
                } else {
                    writer.write_all(&buf).await?;
                    writer.flush().await
                }
            }
            TcpFragmentMode::TcpSegment {
                length_sequence_bytes,
                interval_sequence_ms,
                max_splits,
                ..
            } => {
                write_raw_segment_sequence(
                    &mut writer,
                    &buf,
                    length_sequence_bytes,
                    interval_sequence_ms,
                    *max_splits,
                )
                .await
            }
        }
    }
    .await;
    (writer, res)
}

impl AsyncRead for AntiDpiTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read_half).poll_read(cx, buf)
    }
}

impl AsyncWrite for AntiDpiTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some((mut fut, accepted_len)) = self.in_flight.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready((w, res)) => {
                    self.write_half = Some(w);
                    return Poll::Ready(res.map(|()| accepted_len));
                }
                Poll::Pending => {
                    self.in_flight = Some((fut, accepted_len));
                    return Poll::Pending;
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let next_idx = self.write_index.saturating_add(1);
        if self.needs_async_intercept(next_idx) {
            let Some(writer) = self.write_half.take() else {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            };
            self.write_index = next_idx;
            let cfg = self.cfg.clone();
            #[cfg(target_os = "linux")]
            let netns_handle = self.netns_handle.clone();
            let owned = buf.to_vec();
            let mut fut: WriteTaskFuture = Box::pin(execute_anti_dpi_write(
                writer,
                owned,
                cfg,
                #[cfg(target_os = "linux")]
                netns_handle,
                next_idx,
            ));
            return match fut.as_mut().poll(cx) {
                Poll::Ready((w, res)) => {
                    self.write_half = Some(w);
                    Poll::Ready(res.map(|()| buf.len()))
                }
                Poll::Pending => {
                    self.in_flight = Some((fut, buf.len()));
                    Poll::Pending
                }
            };
        }

        self.write_index = next_idx;
        let Some(writer) = self.write_half.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        Pin::new(writer).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let next_idx = self.write_index.saturating_add(1);
        if self.in_flight.is_none()
            && !self.needs_async_intercept(next_idx)
            && self.write_half.is_some()
        {
            if bufs.iter().all(|slice| slice.is_empty()) {
                return Poll::Ready(Ok(0));
            }
            let Some(writer) = self.write_half.as_mut() else {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            };
            let poll = Pin::new(writer).poll_write_vectored(cx, bufs);
            if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
                self.write_index = next_idx;
            }
            return poll;
        }
        let Some(first) = bufs.iter().find(|slice| !slice.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        self.poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        self.in_flight.is_none()
            && !self.needs_async_intercept(self.write_index.saturating_add(1))
            && self
                .write_half
                .as_ref()
                .is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((mut fut, accepted_len)) = self.in_flight.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready((w, res)) => {
                    self.write_half = Some(w);
                    if let Err(err) = res {
                        return Poll::Ready(Err(err));
                    }
                    let _ = accepted_len;
                }
                Poll::Pending => {
                    self.in_flight = Some((fut, accepted_len));
                    return Poll::Pending;
                }
            }
        }
        let Some(writer) = self.write_half.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        Pin::new(writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((mut fut, accepted_len)) = self.in_flight.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready((w, res)) => {
                    self.write_half = Some(w);
                    if let Err(err) = res {
                        return Poll::Ready(Err(err));
                    }
                    let _ = accepted_len;
                }
                Poll::Pending => {
                    self.in_flight = Some((fut, accepted_len));
                    return Poll::Pending;
                }
            }
        }
        let Some(writer) = self.write_half.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(writer).poll_shutdown(cx)
    }
}

impl crate::RecordPlaintextBudget for AntiDpiTcpStream {}
