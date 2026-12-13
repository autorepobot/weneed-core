// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared QUIC capabilities for XHTTP/H3, Hysteria 2, and native QUIC transports.
//!
//! Implements:
//! - Global QUIC connection memory budget enforcement (`general.limits.quic.maxMemoryBytes`)
//! - Custom `EndpointConfig` + incoming `ResetToken` suppression for `disableStatelessReset: true`
//! - Single-endpoint multi-socket multiplexing (`MultiSocketUdpAdapter`) for multi-port servers
//! - Zero-drop client `(IP/CIDR, port)` + ephemeral local-port hopping (`HoppingUdpSocket`)
//! - Shared `quinn::TransportConfig` construction from native QUIC settings

use std::{
    collections::HashMap,
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::{Duration, Instant},
};

use aws_lc_rs::{hmac, rand as lc_rand};
use quinn::{
    AsyncUdpSocket, EndpointConfig, UdpPoller,
    congestion::{ControllerFactory, CubicConfig, NewRenoConfig},
    udp::{RecvMeta, Transmit},
};
#[cfg(feature = "experimental-h3")]
use quinn::{IdleTimeout, TransportConfig, VarInt};
use weneed_config_adapter::{
    NativeBbrProfile, NativeQuicCongestion, NativeQuicHoppingPlan, NativeQuicHoppingTargetIp,
};
#[cfg(feature = "experimental-h3")]
use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, NativeQuicWindowPlan};
use weneed_h3_transport::congestion::{BbrProfile, BrutalConfig, ProfiledBbrConfig};

const RESET_TOKEN_LEN: usize = 16;
const RESET_RING_CAPACITY: usize = 64;
const QUIC_SHORT_HEADER_BIT: u8 = 0x80;
const QUIC_DEFAULT_LOCAL_CID_LEN: usize = 8;
const MAX_MULTI_SOCKET_PEER_ROUTES: usize = 4096;
const MULTI_SOCKET_TAG_MASK: u128 = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000;
const MULTI_SOCKET_TAG_PREFIX: u128 = 0xfd77_6e6d_7300_0000_0000_0000_0000_0000;
const ONE_YEAR: Duration = Duration::from_hours(24 * 365);

pub use weneed_platform_net::quic_memory_budget::{QuicMemoryBudget, QuicMemoryGuard};

/// Role-based default QUIC receive windows (`init -> max` auto-tuning bounds).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicWindowDefaults {
    pub init_stream: u64,
    pub max_stream: u64,
    pub init_conn: u64,
    pub max_conn: u64,
}

impl QuicWindowDefaults {
    /// Unified outbound client defaults (`8 MiB -> 8 MiB` stream, `20 MiB -> 20 MiB` conn).
    #[must_use]
    pub const fn client() -> Self {
        Self {
            init_stream: weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
            max_stream: weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
            init_conn: weneed_config_adapter::DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
            max_conn: weneed_config_adapter::DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
        }
    }

    /// Unified inbound server defaults (`1 MiB -> 8 MiB` stream, `2.5 MiB -> 20 MiB` conn).
    #[must_use]
    pub const fn server() -> Self {
        Self {
            init_stream: weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
            max_stream: weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
            init_conn: weneed_config_adapter::DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
            max_conn: weneed_config_adapter::DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
        }
    }
}

/// Parameters required to construct a [`quinn::TransportConfig`] from native QUIC configuration.
#[cfg(feature = "experimental-h3")]
pub struct QuicTransportSpec<'a> {
    pub congestion: &'a NativeQuicCongestion,
    pub windows: NativeQuicWindowPlan,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub node_gso: bool,
    pub general_quic: NativeQuicGeneralPlan,
    pub limits: GeneralQuicLimits,
    pub window_defaults: QuicWindowDefaults,
    pub default_send_window: u64,
    pub max_concurrent_bidi_streams: Option<u32>,
    pub max_concurrent_uni_streams: Option<u32>,
    pub congestion_override: Option<Arc<dyn ControllerFactory + Send + Sync>>,
}

#[cfg(feature = "experimental-h3")]
fn clamp_varint(value: u64) -> VarInt {
    let clamped = value.min(VarInt::MAX.into_inner());
    VarInt::try_from(clamped).unwrap_or(VarInt::MAX)
}

#[must_use]
pub fn congestion_factory(
    congestion: &NativeQuicCongestion,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    match congestion {
        NativeQuicCongestion::Bbr {
            profile,
            initial_cwnd_packets,
        } => {
            let mapped = match profile {
                NativeBbrProfile::Standard => BbrProfile::Standard,
                NativeBbrProfile::Conservative => BbrProfile::Conservative,
                NativeBbrProfile::Aggressive => BbrProfile::Aggressive,
            };
            Arc::new(ProfiledBbrConfig::new(mapped, initial_cwnd_packets.get()))
        }
        NativeQuicCongestion::Cubic => Arc::new(CubicConfig::default()),
        NativeQuicCongestion::Reno => Arc::new(NewRenoConfig::default()),
        NativeQuicCongestion::Brutal {
            up_mbps,
            disable_loss_compensation,
        } => Arc::new(BrutalConfig::from_mbps(
            up_mbps.get(),
            *disable_loss_compensation,
        )),
    }
}

/// Encodes a [`Duration`] as a QUIC millisecond [`IdleTimeout`] without truncating
/// positive sub-millisecond durations to `0` (which disables local idle timeout per RFC 9000).
/// Exact `Duration::ZERO` stays `0`, positive fractional milliseconds round up, and values
/// exceeding `VarInt::MAX` milliseconds return `None` so callers keep the existing fallback
/// without risking platform `Instant::add` overflow.
#[cfg(feature = "experimental-h3")]
#[must_use]
fn encode_idle_timeout(timeout: Duration) -> Option<IdleTimeout> {
    let millis = timeout.as_nanos().div_ceil(1_000_000);
    VarInt::try_from(millis).ok().map(IdleTimeout::from)
}

#[cfg(feature = "experimental-h3")]
#[must_use]
pub fn build_transport_config(spec: &QuicTransportSpec<'_>) -> (TransportConfig, u64) {
    let (transport, windows) = build_transport_windows(spec);
    (transport, windows.reservation(false, weneed_config_adapter::QuicDatagrams::Disabled))
}

/// Return resolved windows for protocols which configure datagram queues or
/// pin the client receive window before admission.
#[cfg(feature = "experimental-h3")]
#[must_use]
pub fn build_transport_windows(
    spec: &QuicTransportSpec<'_>,
) -> (TransportConfig, weneed_config_adapter::EffectiveQuicWindows) {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(None).datagram_send_buffer_size(0);
    if let Some(bidi) = spec.max_concurrent_bidi_streams {
        transport.max_concurrent_bidi_streams(VarInt::from_u32(bidi));
    }
    if let Some(uni) = spec.max_concurrent_uni_streams {
        transport.max_concurrent_uni_streams(VarInt::from_u32(uni));
    }

    let resolved = spec.windows.resolve_windows(
        spec.window_defaults.init_stream,
        spec.window_defaults.max_stream,
        spec.window_defaults.init_conn,
        spec.window_defaults.max_conn,
        spec.default_send_window,
        spec.limits,
    );
    transport.stream_receive_window(clamp_varint(resolved.init_stream));
    transport.max_stream_receive_window(clamp_varint(resolved.max_stream));
    transport.receive_window(clamp_varint(resolved.init_conn));
    transport.max_receive_window(clamp_varint(resolved.max_conn));
    transport.send_window(resolved.send);

    if let Some(idle) = encode_idle_timeout(spec.max_idle_timeout) {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(spec.keep_alive_interval);
    transport.initial_mtu(spec.initial_packet_size_bytes.max(1200));
    if spec.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    transport.enable_segmentation_offload(spec.general_quic.gso && spec.node_gso);

    let factory = spec
        .congestion_override
        .as_ref()
        .map_or_else(|| congestion_factory(spec.congestion), Arc::clone);
    transport.congestion_controller_factory(factory);

    (transport, resolved)
}

/// Known-key HMAC adapter enabling [`StatelessResetFilterSocket`] to identify and drop stateless resets.
pub struct KnownHmacKey {
    key: hmac::Key,
}

impl std::fmt::Debug for KnownHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownHmacKey").finish_non_exhaustive()
    }
}

impl KnownHmacKey {
    fn random() -> io::Result<Arc<Self>> {
        let mut secret = [0u8; 32];
        lc_rand::fill(&mut secret).map_err(|_| io::Error::other("random reset key generation"))?;
        Ok(Arc::new(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
        }))
    }

    #[must_use]
    fn reset_token_for(&self, dst_cid: &[u8]) -> [u8; RESET_TOKEN_LEN] {
        let tag = hmac::sign(&self.key, dst_cid);
        let mut out = [0u8; RESET_TOKEN_LEN];
        if let Some(prefix) = tag.as_ref().get(..RESET_TOKEN_LEN) {
            out.copy_from_slice(prefix);
        }
        out
    }
}

impl quinn::crypto::HmacKey for KnownHmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let tag = hmac::sign(&self.key, data);
        let tag_bytes = tag.as_ref();
        if let Some(dst) = signature_out.get_mut(..tag_bytes.len()) {
            dst.copy_from_slice(tag_bytes);
        }
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), quinn::crypto::CryptoError> {
        hmac::verify(&self.key, data, signature).map_err(|_| quinn::crypto::CryptoError)
    }
}

#[derive(Debug)]
struct ResetTokenRing {
    entries: [[u8; RESET_TOKEN_LEN]; RESET_RING_CAPACITY],
    cursor: usize,
    count: usize,
}

impl ResetTokenRing {
    const fn new() -> Self {
        Self {
            entries: [[0u8; RESET_TOKEN_LEN]; RESET_RING_CAPACITY],
            cursor: 0,
            count: 0,
        }
    }

    fn push(&mut self, token: [u8; RESET_TOKEN_LEN]) {
        if let Some(slot) = self.entries.get_mut(self.cursor) {
            *slot = token;
        }
        self.cursor = (self.cursor + 1) % RESET_RING_CAPACITY;
        if self.count < RESET_RING_CAPACITY {
            self.count += 1;
        }
    }

    fn contains(&self, candidate: &[u8]) -> bool {
        if candidate.len() != RESET_TOKEN_LEN {
            return false;
        }
        self.entries
            .get(..self.count)
            .unwrap_or(&self.entries)
            .iter()
            .any(|entry| entry == candidate)
    }
}

/// Builds a [`quinn::EndpointConfig`] and returns an optional [`KnownHmacKey`] when stateless resets are disabled.
///
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn prepare_endpoint_config(
    disable_stateless_reset: bool,
) -> io::Result<(EndpointConfig, Option<Arc<KnownHmacKey>>)> {
    if !disable_stateless_reset {
        return Ok((EndpointConfig::default(), None));
    }
    let key = KnownHmacKey::random()?;
    let mut cfg = EndpointConfig::new(Arc::clone(&key) as Arc<dyn quinn::crypto::HmacKey>);
    cfg.min_reset_interval(ONE_YEAR);
    Ok((cfg, Some(key)))
}

/// Socket wrapper that drops server-generated QUIC Stateless Reset packets when `disableStatelessReset: true`.
#[derive(Debug)]
pub struct StatelessResetFilterSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    reset_key: Arc<KnownHmacKey>,
    tokens: Mutex<ResetTokenRing>,
}

impl StatelessResetFilterSocket {
    #[must_use]
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, reset_key: Arc<KnownHmacKey>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            reset_key,
            tokens: Mutex::new(ResetTokenRing::new()),
        })
    }

    fn record_incoming(&self, packet: &[u8]) {
        // Record reset token for every short-header QUIC datagram arriving at this server socket.
        if let Some((&first, rest)) = packet.split_first()
            && (first & QUIC_SHORT_HEADER_BIT) == 0
            && let Some(cid) = rest.get(..QUIC_DEFAULT_LOCAL_CID_LEN)
        {
            let token = self.reset_key.reset_token_for(cid);
            self.tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(token);
        }
    }

    fn is_stateless_reset(&self, contents: &[u8], segment_size: Option<usize>) -> bool {
        if segment_size.is_some()
            || contents.len() < 21
            || contents
                .first()
                .is_none_or(|&first| (first & QUIC_SHORT_HEADER_BIT) != 0)
        {
            return false;
        }
        let Some(tail) = contents.last_chunk::<RESET_TOKEN_LEN>() else {
            return false;
        };
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(tail)
    }
}

impl AsyncUdpSocket for StatelessResetFilterSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.is_stateless_reset(transmit.contents, transmit.segment_size) {
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, meta))?;
        for (buf, item) in buffers.iter().zip(meta.iter()).take(count) {
            let len = item.len.min(buf.len());
            let step = if item.stride == 0 || item.stride > len {
                len
            } else {
                item.stride
            };
            if step > 0
                && let Some(slice) = buf.get(..len)
            {
                for datagram in slice.chunks(step) {
                    self.record_incoming(datagram);
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct CidKey {
    len: u8,
    bytes: [u8; 20],
}

impl CidKey {
    fn from_slice(cid: &[u8]) -> Option<Self> {
        if cid.is_empty() || cid.len() > 20 {
            return None;
        }
        let mut bytes = [0u8; 20];
        bytes.get_mut(..cid.len())?.copy_from_slice(cid);
        Some(Self {
            len: u8::try_from(cid.len()).ok()?,
            bytes,
        })
    }

    const fn len_bit(self) -> u32 {
        1u32 << (self.len as u32)
    }
}

fn parse_long_header_cids(pkt: &[u8]) -> Option<(Option<CidKey>, Option<CidKey>)> {
    let (&first, _) = pkt.split_first()?;
    if pkt.len() < 7 || (first & QUIC_SHORT_HEADER_BIT) == 0 {
        return None;
    }
    let dcid_len = usize::from(*pkt.get(5)?);
    let scid_len_idx = 6_usize.checked_add(dcid_len)?;
    let scid_len = usize::from(*pkt.get(scid_len_idx)?);
    let scid_start = scid_len_idx.checked_add(1)?;
    let scid_end = scid_start.checked_add(scid_len)?;
    let dcid = CidKey::from_slice(pkt.get(6..scid_len_idx)?);
    let scid = CidKey::from_slice(pkt.get(scid_start..scid_end)?);
    Some((dcid, scid))
}

fn encode_tag_ip(tag: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(MULTI_SOCKET_TAG_PREFIX | u128::from(tag)))
}

fn decode_tag_ip(ip: Option<IpAddr>) -> Option<u32> {
    let IpAddr::V6(v6) = ip? else {
        return None;
    };
    let bits = u128::from(v6);
    if (bits & MULTI_SOCKET_TAG_MASK) != MULTI_SOCKET_TAG_PREFIX {
        return None;
    }
    let [.., b0, b1, b2, b3] = bits.to_be_bytes();
    let tag = u32::from_be_bytes([b0, b1, b2, b3]);
    (tag != 0).then_some(tag)
}

#[derive(Clone, Copy, Debug)]
struct TagRoute {
    socket_idx: usize,
    orig_dst_ip: Option<IpAddr>,
    last_peer: SocketAddr,
}

#[derive(Debug, Default)]
struct MultiSocketRoutes {
    next_tag: u32,
    tags: HashMap<u32, TagRoute>,
    init_cid_tag: HashMap<(SocketAddr, CidKey), u32>,
    server_cid_tag: HashMap<CidKey, u32>,
    tag_server_cid_len_mask: u32,
    peer_last_socket: HashMap<SocketAddr, (usize, Option<IpAddr>)>,
    tx_cid_socket: HashMap<(SocketAddr, CidKey), usize>,
    peer_cid_len_mask: HashMap<SocketAddr, u32>,
    server_to_client_cid: HashMap<CidKey, CidKey>,
    server_cid_len_mask: u32,
}

impl MultiSocketRoutes {
    fn bound_tables(&mut self) {
        if self.tags.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
            || self.init_cid_tag.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
            || self.server_cid_tag.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
        {
            self.tags.clear();
            self.init_cid_tag.clear();
            self.server_cid_tag.clear();
            self.tag_server_cid_len_mask = 0;
        }
        if self.peer_last_socket.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.peer_last_socket.clear();
            self.peer_cid_len_mask.clear();
        }
        if self.tx_cid_socket.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.tx_cid_socket.clear();
        }
        if self.server_to_client_cid.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.server_to_client_cid.clear();
            self.server_cid_len_mask = 0;
        }
    }

    fn allocate_tag(&mut self) -> u32 {
        let next = self.next_tag.wrapping_add(1).max(1);
        self.next_tag = next;
        next
    }

    fn lookup_tag_by_server_cid(&self, pkt: &[u8]) -> Option<u32> {
        if self.tag_server_cid_len_mask == 0 || pkt.len() < 2 {
            return None;
        }
        for len in 1usize..=20 {
            if (self.tag_server_cid_len_mask & (1u32 << len)) == 0 {
                continue;
            }
            if let Some(server_cid) = pkt.get(1..=len).and_then(CidKey::from_slice)
                && let Some(&tag) = self.server_cid_tag.get(&server_cid)
            {
                return Some(tag);
            }
        }
        None
    }

    fn resolve_incoming_tag(
        &mut self,
        peer: SocketAddr,
        idx: usize,
        orig_dst_ip: Option<IpAddr>,
        first_pkt: &[u8],
    ) -> u32 {
        self.bound_tables();
        let existing_or_new = match first_pkt.first().copied() {
            Some(first) if (first & QUIC_SHORT_HEADER_BIT) != 0 => {
                if let Some((rx_dcid, rx_scid)) = parse_long_header_cids(first_pkt) {
                    if let Some(tag) = rx_dcid.and_then(|cid| self.server_cid_tag.get(&cid).copied())
                    {
                        tag
                    } else if let Some(key_cid) = rx_scid.or(rx_dcid) {
                        if let Some(&tag) = self.init_cid_tag.get(&(peer, key_cid)) {
                            tag
                        } else {
                            let tag = self.allocate_tag();
                            self.init_cid_tag.insert((peer, key_cid), tag);
                            tag
                        }
                    } else {
                        self.allocate_tag()
                    }
                } else {
                    self.allocate_tag()
                }
            }
            Some(_) => self
                .lookup_tag_by_server_cid(first_pkt)
                .unwrap_or_else(|| self.allocate_tag()),
            None => self.allocate_tag(),
        };

        self.tags.insert(
            existing_or_new,
            TagRoute {
                socket_idx: idx,
                orig_dst_ip,
                last_peer: peer,
            },
        );
        existing_or_new
    }

    fn record_incoming_packet(
        &mut self,
        peer: SocketAddr,
        idx: usize,
        orig_dst_ip: Option<IpAddr>,
        pkt: &[u8],
    ) {
        self.bound_tables();
        self.peer_last_socket.insert(peer, (idx, orig_dst_ip));
        let Some(&first) = pkt.first() else {
            return;
        };
        if (first & QUIC_SHORT_HEADER_BIT) != 0 {
            if let Some((rx_dcid, rx_scid)) = parse_long_header_cids(pkt) {
                if let Some(client_cid) = rx_scid {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                }
                if let Some(server_cid) = rx_dcid
                    && let Some(&client_cid) = self.server_to_client_cid.get(&server_cid)
                {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                }
            }
        } else if self.server_cid_len_mask != 0 && pkt.len() >= 2 {
            for len in 1usize..=20 {
                if (self.server_cid_len_mask & (1u32 << len)) == 0 {
                    continue;
                }
                let Some(server_cid) = pkt.get(1..=len).and_then(CidKey::from_slice) else {
                    continue;
                };
                if let Some(&client_cid) = self.server_to_client_cid.get(&server_cid) {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                    break;
                }
            }
        }
    }

    fn record_tx_long_header_cids(&mut self, tag: Option<u32>, dest: SocketAddr, pkt: &[u8]) {
        if pkt.first().is_none_or(|&b| (b & QUIC_SHORT_HEADER_BIT) == 0) {
            return;
        }
        if let Some((tx_dcid, tx_scid)) = parse_long_header_cids(pkt) {
            if let (Some(client_cid), Some(server_cid)) = (tx_dcid, tx_scid) {
                self.server_to_client_cid.insert(server_cid, client_cid);
                self.server_cid_len_mask |= server_cid.len_bit();
            }
            if let (Some(tag_val), Some(server_cid)) = (tag, tx_scid) {
                self.server_cid_tag.insert(server_cid, tag_val);
                self.tag_server_cid_len_mask |= server_cid.len_bit();
            }
            let _ = dest;
        }
    }

    fn resolve_tagged_tx(
        &mut self,
        tag: u32,
        dest: SocketAddr,
        contents: &[u8],
        segment_size: Option<usize>,
        socket_count: usize,
    ) -> (usize, Option<IpAddr>) {
        self.bound_tables();
        let max_idx = socket_count.saturating_sub(1);
        if !contents.is_empty() {
            let step = segment_size
                .filter(|&s| s > 0 && s < contents.len())
                .unwrap_or(contents.len());
            for chunk in contents.chunks(step) {
                self.record_tx_long_header_cids(Some(tag), dest, chunk);
            }
        }
        if let Some(entry) = self.tags.get_mut(&tag) {
            if dest == entry.last_peer {
                return (entry.socket_idx.min(max_idx), entry.orig_dst_ip);
            }
            if let Some(&(peer_idx, peer_orig_ip)) = self.peer_last_socket.get(&dest) {
                let bounded_idx = peer_idx.min(max_idx);
                entry.socket_idx = bounded_idx;
                entry.orig_dst_ip = peer_orig_ip;
                entry.last_peer = dest;
                return (bounded_idx, peer_orig_ip);
            }
            return (entry.socket_idx.min(max_idx), entry.orig_dst_ip);
        }
        let fallback_pkt = match segment_size {
            Some(seg) if seg > 0 && seg < contents.len() => contents.get(..seg).unwrap_or(contents),
            _ => contents,
        };
        (
            self.resolve_and_record_tx(dest, fallback_pkt, socket_count),
            None,
        )
    }

    fn resolve_and_record_tx(&mut self, dest: SocketAddr, pkt: &[u8], socket_count: usize) -> usize {
        self.bound_tables();
        let max_idx = socket_count.saturating_sub(1);
        let fallback = self
            .peer_last_socket
            .get(&dest)
            .map_or(0, |&(idx, _)| idx)
            .min(max_idx);
        let Some(&first) = pkt.first() else {
            return fallback;
        };
        if (first & QUIC_SHORT_HEADER_BIT) != 0 {
            if let Some((tx_dcid, tx_scid)) = parse_long_header_cids(pkt) {
                if let (Some(client_cid), Some(server_cid)) = (tx_dcid, tx_scid) {
                    self.server_to_client_cid.insert(server_cid, client_cid);
                    self.server_cid_len_mask |= server_cid.len_bit();
                }
                if let Some(client_cid) = tx_dcid
                    && let Some(&idx) = self.tx_cid_socket.get(&(dest, client_cid))
                {
                    return idx.min(max_idx);
                }
            }
        } else if pkt.len() >= 2
            && let Some(&mask) = self.peer_cid_len_mask.get(&dest)
        {
            for len in 1usize..=20 {
                if (mask & (1u32 << len)) == 0 {
                    continue;
                }
                if let Some(client_cid) = pkt.get(1..=len).and_then(CidKey::from_slice)
                    && let Some(&idx) = self.tx_cid_socket.get(&(dest, client_cid))
                {
                    return idx.min(max_idx);
                }
            }
        }
        fallback
    }
}

/// Combines multiple server UDP sockets into a single QUIC endpoint with per-connection socket affinity.
#[derive(Debug)]
pub struct MultiSocketUdpAdapter {
    sockets: Vec<Arc<dyn AsyncUdpSocket>>,
    routes: Mutex<MultiSocketRoutes>,
    rr_next: AtomicUsize,
}

impl MultiSocketUdpAdapter {
    /// Creates a multi-socket UDP adapter from a non-empty set of sockets.
    ///
    /// # Panics
    ///
    /// Panics if `sockets` is empty.
    #[must_use]
    pub fn new(sockets: Vec<Arc<dyn AsyncUdpSocket>>) -> Arc<Self> {
        assert!(!sockets.is_empty(), "MultiSocketUdpAdapter requires at least one socket");
        Arc::new(Self {
            sockets,
            routes: Mutex::new(MultiSocketRoutes::default()),
            rr_next: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn wrap(
        mut sockets: Vec<Arc<dyn AsyncUdpSocket>>,
        reset_key: Option<Arc<KnownHmacKey>>,
    ) -> Arc<dyn AsyncUdpSocket> {
        let base: Arc<dyn AsyncUdpSocket> =
            if sockets.len() == 1 && let Some(single) = sockets.pop() {
                single
            } else {
                Self::new(sockets)
            };
        match reset_key {
            Some(key) => StatelessResetFilterSocket::new(base, key),
            None => base,
        }
    }
}

impl AsyncUdpSocket for MultiSocketUdpAdapter {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let pollers = self
            .sockets
            .iter()
            .map(|sock| Arc::clone(sock).create_io_poller())
            .collect();
        Box::pin(MultiUdpPoller { pollers })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if let Some(tag) = decode_tag_ip(transmit.src_ip) {
            let (idx, orig_src_ip) = self
                .routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .resolve_tagged_tx(
                    tag,
                    transmit.destination,
                    transmit.contents,
                    transmit.segment_size,
                    self.sockets.len(),
                );
            let mapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: orig_src_ip,
            };
            let Some(sock) = self.sockets.get(idx) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "resolved UDP socket index out of range",
                ));
            };
            return sock.try_send(&mapped);
        }
        let first_pkt = match transmit.segment_size {
            Some(seg) if seg > 0 && seg < transmit.contents.len() => {
                transmit.contents.get(..seg).unwrap_or(transmit.contents)
            }
            _ => transmit.contents,
        };
        let idx = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve_and_record_tx(transmit.destination, first_pkt, self.sockets.len());
        let Some(sock) = self.sockets.get(idx) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "resolved UDP socket index out of range",
            ));
        };
        sock.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let len = self.sockets.len();
        let start = self.rr_next.load(Ordering::Relaxed) % len;
        let mut first_err: Option<io::Error> = None;

        for offset in 0..len {
            let idx = (start + offset) % len;
            let Some(sock) = self.sockets.get(idx) else {
                continue;
            };
            match sock.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(count)) => {
                    if count > 0 {
                        let mut routes = self
                            .routes
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for (buf, item) in buffers.iter().zip(meta.iter_mut()).take(count) {
                            let data_len = item.len.min(buf.len());
                            let data = buf.get(..data_len).unwrap_or(&[]);
                            let stride = if item.stride > 0 && item.stride < data.len() {
                                item.stride
                            } else {
                                data.len()
                            };
                            let first_pkt = if stride == 0 {
                                &[]
                            } else {
                                data.get(..stride).unwrap_or(data)
                            };
                            let tag = routes.resolve_incoming_tag(
                                item.addr,
                                idx,
                                item.dst_ip,
                                first_pkt,
                            );
                            if stride == 0 {
                                routes.record_incoming_packet(item.addr, idx, item.dst_ip, &[]);
                            } else {
                                for chunk in data.chunks(stride) {
                                    routes.record_incoming_packet(
                                        item.addr,
                                        idx,
                                        item.dst_ip,
                                        chunk,
                                    );
                                }
                            }
                            item.dst_ip = Some(encode_tag_ip(tag));
                        }
                    }
                    self.rr_next.store((idx + 1) % len, Ordering::Relaxed);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Poll::Pending => {}
            }
        }
        match first_err {
            Some(err) => Poll::Ready(Err(err)),
            None => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let Some(sock) = self.sockets.first() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "multi-socket UDP adapter has no sockets",
            ));
        };
        sock.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|sock| sock.max_transmit_segments())
            .min()
            .unwrap_or(1)
            .max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|sock| sock.max_receive_segments())
            .min()
            .unwrap_or(1)
            .max(1)
    }

    fn may_fragment(&self) -> bool {
        self.sockets.iter().any(|sock| sock.may_fragment())
    }
}

#[derive(Debug)]
struct MultiUdpPoller {
    pollers: Vec<Pin<Box<dyn UdpPoller>>>,
}

impl UdpPoller for MultiUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut all_ready = true;
        for poller in &mut self.pollers {
            match poller.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    all_ready = false;
                }
            }
        }
        if all_ready {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

fn csprng_u32() -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn csprng_u64() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn csprng_u128() -> io::Result<u128> {
    let mut bytes = [0u8; 16];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u128::from_le_bytes(bytes))
}

fn sample_hop_interval(range: (u32, u32)) -> Option<Duration> {
    let (min_s, max_s) = range;
    if max_s == 0 {
        return None;
    }
    let lo = min_s.min(max_s);
    let hi = min_s.max(max_s);
    if lo == hi {
        return Some(Duration::from_secs(u64::from(lo)));
    }
    let span = u64::from(hi - lo) + 1;
    let offset = csprng_u64().map_or(0, |r| r % span);
    Some(Duration::from_secs(u64::from(lo) + offset))
}

/// Samples a concrete destination `(ip, port)` from `hopping` using canonical defaults for empty dims.
///
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn sample_hop_destination(
    canonical: SocketAddr,
    hopping: &NativeQuicHoppingPlan,
) -> io::Result<SocketAddr> {
    let port = if hopping.ports.is_empty() {
        canonical.port()
    } else {
        let total: u64 = hopping
            .ports
            .iter()
            .map(|&(start, end)| u64::from(end.saturating_sub(start)) + 1)
            .sum();
        if total == 0 {
            canonical.port()
        } else {
            let mut pick = csprng_u64()? % total;
            let mut chosen = canonical.port();
            for &(start, end) in &*hopping.ports {
                let width = u64::from(end.saturating_sub(start)) + 1;
                if pick < width {
                    chosen = start.saturating_add(u16::try_from(pick).unwrap_or(u16::MAX));
                    break;
                }
                pick -= width;
            }
            chosen
        }
    };

    let ip = if hopping.ips.is_empty() {
        canonical.ip()
    } else {
        let idx = usize::try_from(csprng_u64()? % (hopping.ips.len() as u64)).unwrap_or(0);
        match hopping
            .ips
            .get(idx)
            .copied()
            .unwrap_or(NativeQuicHoppingTargetIp::Single(canonical.ip()))
        {
            NativeQuicHoppingTargetIp::Single(ip) => ip,
            NativeQuicHoppingTargetIp::Cidr { network, prefix } => match network {
                IpAddr::V4(v4) => {
                    let host_bits = 32u8.saturating_sub(prefix);
                    if host_bits == 0 {
                        IpAddr::V4(v4)
                    } else {
                        let mask = u32::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0);
                        let net = u32::from(v4) & mask;
                        let rand_host = csprng_u32()? & !mask;
                        IpAddr::V4(Ipv4Addr::from(net | rand_host))
                    }
                }
                IpAddr::V6(v6) => {
                    let host_bits = 128u8.saturating_sub(prefix);
                    if host_bits == 0 {
                        IpAddr::V6(v6)
                    } else {
                        let mask = u128::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0);
                        let net = u128::from(v6) & mask;
                        let rand_host = csprng_u128()? & !mask;
                        IpAddr::V6(Ipv6Addr::from(net | rand_host))
                    }
                }
            },
        }
    };

    Ok(SocketAddr::new(ip, port))
}

pub type HopDialFuture =
    Pin<Box<dyn Future<Output = io::Result<Arc<dyn AsyncUdpSocket>>> + Send>>;
pub type HopDialFn = Arc<dyn Fn(SocketAddr) -> HopDialFuture + Send + Sync>;

fn is_soft_udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    ) || matches!(error.raw_os_error(), Some(10054 | 10040))
}

struct HoppingState {
    current: Arc<dyn AsyncUdpSocket>,
    previous: Option<Arc<dyn AsyncUdpSocket>>,
    poller: Pin<Box<dyn UdpPoller>>,
    destination: SocketAddr,
    next_hop_at: Option<Instant>,
    hop_in_flight: bool,
}

impl std::fmt::Debug for HoppingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoppingState")
            .field("destination", &self.destination)
            .field("has_previous", &self.previous.is_some())
            .field("hop_in_flight", &self.hop_in_flight)
            .finish_non_exhaustive()
    }
}

/// Client UDP socket performing initial or periodic `(IP/CIDR, port)` and local-port hopping.
///
/// Canonicalizes receive source addresses to Quinn's logical server address while rotating
/// fresh unconnected OS UDP sockets with a 1-generation `previous` overlap window.
pub struct HoppingUdpSocket {
    self_weak: Weak<Self>,
    canonical_remote: SocketAddr,
    hopping: NativeQuicHoppingPlan,
    dialer: HopDialFn,
    closed: AtomicBool,
    state: Mutex<HoppingState>,
    reader_waker: Mutex<Option<Waker>>,
    writer_waker: Mutex<Option<Waker>>,
}

impl std::fmt::Debug for HoppingUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoppingUdpSocket")
            .field("canonical_remote", &self.canonical_remote)
            .field("interval_secs", &self.hopping.interval_secs)
            .finish_non_exhaustive()
    }
}

impl HoppingUdpSocket {
    #[must_use]
    pub fn new(
        canonical_remote: SocketAddr,
        initial_destination: SocketAddr,
        initial_socket: Arc<dyn AsyncUdpSocket>,
        hopping: NativeQuicHoppingPlan,
        dialer: HopDialFn,
    ) -> Arc<Self> {
        let poller = Arc::clone(&initial_socket).create_io_poller();
        let next_hop_at = sample_hop_interval(hopping.interval_secs).map(|d| Instant::now() + d);
        Arc::new_cyclic(|weak| Self {
            self_weak: Weak::clone(weak),
            canonical_remote,
            hopping,
            dialer,
            closed: AtomicBool::new(false),
            state: Mutex::new(HoppingState {
                current: initial_socket,
                previous: None,
                poller,
                destination: initial_destination,
                next_hop_at,
                hop_in_flight: false,
            }),
            reader_waker: Mutex::new(None),
            writer_waker: Mutex::new(None),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn current_destination(&self) -> SocketAddr {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .destination
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn current_local_addr(&self) -> io::Result<SocketAddr> {
        let sock = Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        );
        sock.local_addr()
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn wake_rw(&self) {
        if let Some(w) = self
            .reader_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            w.wake();
        }
        if let Some(w) = self
            .writer_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            w.wake();
        }
    }

    fn maybe_trigger_hop(&self) {
        let Some(interval) = sample_hop_interval(self.hopping.interval_secs) else {
            return;
        };
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        let should_hop = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.hop_in_flight {
                false
            } else if let Some(deadline) = state.next_hop_at
                && now >= deadline
            {
                state.hop_in_flight = true;
                state.next_hop_at = Some(now + interval);
                true
            } else {
                false
            }
        };
        if !should_hop {
            return;
        }
        let Ok(next_dest) = sample_hop_destination(self.canonical_remote, &self.hopping) else {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hop_in_flight = false;
            return;
        };
        let weak = Weak::clone(&self.self_weak);
        let fut = (self.dialer)(next_dest);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let res = fut.await;
                if let Some(this) = weak.upgrade() {
                    this.finish_hop(next_dest, res);
                }
            });
        } else {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hop_in_flight = false;
        }
    }

    fn finish_hop(&self, next_dest: SocketAddr, result: io::Result<Arc<dyn AsyncUdpSocket>>) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.hop_in_flight = false;
            if let Ok(new_sock) = result
                && !self.closed.load(Ordering::Acquire)
            {
                let poller = Arc::clone(&new_sock).create_io_poller();
                let old_sock = std::mem::replace(&mut state.current, new_sock);
                state.previous = Some(old_sock);
                state.poller = poller;
                state.destination = next_dest;
                state.next_hop_at =
                    sample_hop_interval(self.hopping.interval_secs).map(|d| Instant::now() + d);
            }
        }
        self.wake_rw();
    }

    fn canonicalize(&self, meta: &mut [RecvMeta], count: usize) {
        for item in meta.iter_mut().take(count) {
            item.addr = self.canonical_remote;
        }
    }
}

impl AsyncUdpSocket for HoppingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(HoppingPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.maybe_trigger_hop();
        let (sock, dest) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (Arc::clone(&state.current), state.destination)
        };
        let mapped = Transmit {
            destination: dest,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        match sock.try_send(&mapped) {
            Ok(()) => Ok(()),
            Err(err) if is_soft_udp_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.maybe_trigger_hop();
        {
            *self
                .reader_waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        }
        let (prev, current) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.previous.clone(), Arc::clone(&state.current))
        };

        if let Some(prev_sock) = prev {
            match prev_sock.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(count)) => {
                    self.canonicalize(meta, count);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(err)) if is_soft_udp_error(&err) => {
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .previous = None;
                }
                Poll::Ready(Err(_)) => {
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .previous = None;
                }
                Poll::Pending => {}
            }
        }

        match current.poll_recv(cx, buffers, meta) {
            Poll::Ready(Ok(count)) => {
                self.canonicalize(meta, count);
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(err)) if is_soft_udp_error(&err) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current_local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .may_fragment()
    }
}

#[derive(Debug)]
struct HoppingPoller {
    socket: Arc<HoppingUdpSocket>,
}

impl UdpPoller for HoppingPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.maybe_trigger_hop();
        *self
            .socket
            .writer_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        let mut state = self
            .socket
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.poller.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/quic_shared_tests.rs"]
mod tests;
