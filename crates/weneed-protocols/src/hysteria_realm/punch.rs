// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria Realm `HYRLMv1` hole-punch codec, symmetric NAT expansion, and UDP demuxer.
//!
//! Layers `RealmDemuxUdpSocket` outermost around the raw UDP socket below
//! `ObfsUdpSocket` so STUN probes and `HYRLMv1` punch datagrams bypass
//! `Salamander`/`Gecko` obfuscation while QUIC traffic flows unobstructed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::{mpsc, oneshot};
use weneed_config_adapter::Hysteria2RealmIpMode;

const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";
const PUNCH_SALT_LEN: usize = 8;
const PUNCH_NONCE_LEN: usize = 16;
const PUNCH_OBFS_LEN: usize = 32;
const PUNCH_HEADER_LEN: usize = PUNCH_SALT_LEN + PUNCH_MAGIC.len() + 1 + PUNCH_NONCE_LEN;
const PUNCH_MAX_PADDING_DECODE: usize = 1024;
const PUNCH_MAX_PACKET_LEN: usize = PUNCH_HEADER_LEN + PUNCH_MAX_PADDING_DECODE;
const PUNCH_MAX_PADDING_SEND: usize = 64;

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

const MAX_EARLY_QUIC_DATAGRAMS: usize = 64;
const PUNCH_CHANNEL_CAP: usize = 64;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Punch packet kind inside `HYRLMv1\0` frames (`punch.go`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

impl PunchPacketType {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::Ack),
            _ => None,
        }
    }
}

pub fn fill_random_bytes(out: &mut [u8]) {
    let rng = SystemRandom::new();
    if rng.fill(out).is_err() {
        for (idx, byte) in out.iter_mut().enumerate() {
            *byte = u8::try_from(idx & 0xff)
                .unwrap_or(0)
                .wrapping_mul(73)
                .wrapping_add(0xa5);
        }
    }
}

#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0') as char);
        out.push(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0') as char);
    }
    out
}

#[must_use]
pub fn decode_hex_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let raw = hex.as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = raw.as_chunks::<2>();
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn punch_mask(obfs: &[u8; PUNCH_OBFS_LEN], salt: [u8; PUNCH_SALT_LEN]) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(obfs);
    ctx.update(&salt);
    let digest = ctx.finish();
    let mut mask = [0u8; 32];
    mask.copy_from_slice(digest.as_ref());
    mask
}

/// Encodes one `HYRLMv1\0` UDP hole-punch packet matching `hysteria-2.14.0/extras/realm/punch.go`.
#[must_use]
pub fn encode_punch_packet(
    packet_type: PunchPacketType,
    nonce: &[u8; PUNCH_NONCE_LEN],
    obfs: &[u8; PUNCH_OBFS_LEN],
) -> Vec<u8> {
    let mut salt = [0u8; PUNCH_SALT_LEN];
    fill_random_bytes(&mut salt);
    let mut pad_byte = [0u8; 1];
    fill_random_bytes(&mut pad_byte);
    let pad_len = usize::from(pad_byte[0]) % (PUNCH_MAX_PADDING_SEND + 1);

    let mut out = Vec::with_capacity(PUNCH_HEADER_LEN + pad_len);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&PUNCH_MAGIC);
    out.push(packet_type as u8);
    out.extend_from_slice(nonce);
    if pad_len > 0 {
        let pad_start = out.len();
        out.resize(pad_start + pad_len, 0);
        if let Some(pad_slice) = out.get_mut(pad_start..) {
            fill_random_bytes(pad_slice);
        }
    }

    let mask = punch_mask(obfs, salt);
    if let Some(plain) = out.get_mut(PUNCH_SALT_LEN..) {
        for (byte, &m) in plain.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= m;
        }
    }
    out
}

/// Decodes and authenticates a `HYRLMv1\0` punch packet for the expected `(nonce, obfs)`.
#[must_use]
pub fn decode_punch_packet(
    packet: &[u8],
    expected_nonce: &[u8; PUNCH_NONCE_LEN],
    obfs: &[u8; PUNCH_OBFS_LEN],
) -> Option<PunchPacketType> {
    if !(PUNCH_HEADER_LEN..=PUNCH_MAX_PACKET_LEN).contains(&packet.len()) {
        return None;
    }
    let (&salt, masked) = packet.split_first_chunk::<PUNCH_SALT_LEN>()?;
    let mask = punch_mask(obfs, salt);
    let (&magic_raw, after_magic) = masked.split_first_chunk::<8>()?;
    let (&type_raw, after_type) = after_magic.split_first()?;
    let (&nonce_raw, _) = after_type.split_first_chunk::<PUNCH_NONCE_LEN>()?;
    for ((&m_byte, &mask_byte), &expected) in magic_raw
        .iter()
        .zip(mask.iter())
        .zip(PUNCH_MAGIC.iter())
    {
        if (m_byte ^ mask_byte) != expected {
            return None;
        }
    }
    let &mask_type = mask.get(PUNCH_MAGIC.len())?;
    let kind = PunchPacketType::from_byte(type_raw ^ mask_type)?;
    let nonce_offset = PUNCH_MAGIC.len() + 1;
    let mut diff = 0u8;
    for ((&n_byte, &mask_byte), &expected) in nonce_raw
        .iter()
        .zip(mask.iter().cycle().skip(nonce_offset))
        .zip(expected_nonce.iter())
    {
        diff |= (n_byte ^ mask_byte) ^ expected;
    }
    (diff == 0).then_some(kind)
}

/// Filters and expands peer candidate UDP addresses matching `punch_engine.go`.
#[must_use]
pub fn candidate_punch_addrs(
    local_addrs: &[SocketAddr],
    peer_addrs: &[SocketAddr],
    ip_mode: Hysteria2RealmIpMode,
) -> Vec<SocketAddr> {
    let (allow_v4, allow_v6) = allowed_punch_families(local_addrs, ip_mode);
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut candidates: Vec<SocketAddr> = Vec::new();
    for &addr in peer_addrs {
        if addr.port() == 0 {
            continue;
        }
        let family_ok = match addr {
            SocketAddr::V4(_) => allow_v4,
            SocketAddr::V6(_) => allow_v6,
        };
        if family_ok && seen.insert(addr) {
            candidates.push(addr);
        }
    }
    expand_symmetric_nat_candidates(&mut candidates, &mut seen);
    candidates.sort_by_key(ToString::to_string);
    candidates
}

fn allowed_punch_families(
    local_addrs: &[SocketAddr],
    ip_mode: Hysteria2RealmIpMode,
) -> (bool, bool) {
    let has_v4 = local_addrs.iter().any(SocketAddr::is_ipv4);
    let has_v6 = local_addrs.iter().any(SocketAddr::is_ipv6);
    match ip_mode {
        Hysteria2RealmIpMode::V4 => (true, false),
        Hysteria2RealmIpMode::V6 => (false, true),
        Hysteria2RealmIpMode::Dual => {
            if !has_v4 && !has_v6 {
                (true, true)
            } else {
                (has_v4, has_v6)
            }
        }
    }
}

fn expand_symmetric_nat_candidates(
    candidates: &mut Vec<SocketAddr>,
    seen: &mut HashSet<SocketAddr>,
) {
    let mut by_ip: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for &addr in candidates.iter() {
        if let SocketAddr::V4(v4) = addr {
            by_ip.entry(*v4.ip()).or_default().push(v4.port());
        }
    }
    for (ip, mut ports) in by_ip {
        ports.sort_unstable();
        ports.dedup();
        let (Some(&start), Some(&last_port)) = (ports.first(), ports.last()) else {
            continue;
        };
        if ports.len() < 2
            || ports.windows(2).any(|w| {
                w.get(1)
                    .zip(w.first())
                    .is_some_and(|(&b, &a)| b.saturating_sub(a) > SYMMETRIC_NAT_PORT_GAP)
            })
        {
            continue;
        }
        let end = last_port.saturating_add(SYMMETRIC_NAT_EXTRA_PORTS);
        let mut added = 0usize;
        for port in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            let cand = SocketAddr::new(IpAddr::V4(ip), port);
            if seen.insert(cand) {
                candidates.push(cand);
                added += 1;
            }
        }
    }
}

struct RegisteredPunch {
    nonce: [u8; PUNCH_NONCE_LEN],
    obfs: [u8; PUNCH_OBFS_LEN],
    tx: Option<mpsc::Sender<(SocketAddr, PunchPacketType)>>,
    expires_at: Instant,
}

#[derive(Default)]
struct DemuxState {
    stun_waiters: HashMap<[u8; 12], oneshot::Sender<(SocketAddr, Vec<u8>)>>,
    punches: Vec<RegisteredPunch>,
    early_quic: VecDeque<(RecvMeta, Vec<u8>)>,
}

/// Active punch handle returned when registering `(nonce, obfs)` on [`RealmDemuxUdpSocket`].
pub struct PunchRegistration {
    pub rx: mpsc::Receiver<(SocketAddr, PunchPacketType)>,
    nonce: [u8; PUNCH_NONCE_LEN],
    demux: Arc<RealmDemuxUdpSocket>,
}

impl PunchRegistration {
    pub fn keep_grace_window(self, grace: Duration) {
        self.demux.mark_punch_grace(self.nonce, grace);
    }
}

/// UDP socket wrapper placed below `ObfsUdpSocket` to intercept STUN and `HYRLMv1` punch packets.
pub struct RealmDemuxUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    state: Mutex<DemuxState>,
    suppress_icmp: AtomicBool,
}

impl std::fmt::Debug for RealmDemuxUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmDemuxUdpSocket").finish_non_exhaustive()
    }
}

impl RealmDemuxUdpSocket {
    pub fn wrap(inner: Arc<dyn AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            state: Mutex::new(DemuxState::default()),
            suppress_icmp: AtomicBool::new(true),
        })
    }

    pub fn set_suppress_icmp(&self, suppress: bool) {
        self.suppress_icmp.store(suppress, Ordering::Release);
    }

    pub fn register_stun(
        &self,
        tx_id: [u8; 12],
    ) -> oneshot::Receiver<(SocketAddr, Vec<u8>)> {
        let (tx, rx) = oneshot::channel();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stun_waiters.insert(tx_id, tx);
        rx
    }

    pub fn unregister_stun(&self, tx_id: &[u8; 12]) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stun_waiters.remove(tx_id);
    }

    pub fn register_punch(
        self: &Arc<Self>,
        nonce: [u8; PUNCH_NONCE_LEN],
        obfs: [u8; PUNCH_OBFS_LEN],
        ttl: Duration,
    ) -> PunchRegistration {
        let (tx, rx) = mpsc::channel(PUNCH_CHANNEL_CAP);
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.punches.retain(|p| p.expires_at > now);
        if let Some(existing) = guard.punches.iter_mut().find(|p| p.nonce == nonce) {
            existing.obfs = obfs;
            existing.tx = Some(tx);
            existing.expires_at = expires_at;
        } else {
            guard.punches.push(RegisteredPunch {
                nonce,
                obfs,
                tx: Some(tx),
                expires_at,
            });
        }
        PunchRegistration {
            rx,
            nonce,
            demux: Arc::clone(self),
        }
    }

    pub fn mark_punch_grace(&self, nonce: [u8; PUNCH_NONCE_LEN], grace: Duration) {
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.punches.retain(|p| p.expires_at > now);
        if let Some(entry) = guard.punches.iter_mut().find(|p| p.nonce == nonce) {
            entry.tx = None;
            entry.expires_at = now + grace;
        }
    }

    /// Attempts a non-blocking raw UDP send bypassing QUIC obfuscation.
    ///
    /// # Errors
    /// Returns any I/O error reported by the underlying UDP socket.
    pub fn try_send_raw(&self, payload: &[u8], dst: SocketAddr) -> io::Result<()> {
        let transmit = Transmit {
            destination: dst,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };
        self.inner.try_send(&transmit)
    }

    /// Sends a raw UDP datagram, waiting for socket writability on `WouldBlock`.
    ///
    /// # Errors
    /// Returns any I/O error reported while polling writability or sending.
    pub async fn send_raw_async(&self, payload: &[u8], dst: SocketAddr) -> io::Result<()> {
        let mut poller: Option<Pin<Box<dyn UdpPoller>>> = None;
        loop {
            match self.try_send_raw(payload, dst) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let poller_ref = poller
                        .get_or_insert_with(|| Arc::clone(&self.inner).create_io_poller());
                    std::future::poll_fn(|cx| poller_ref.as_mut().poll_writable(cx)).await?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Pumps one read cycle directly before `quinn::Endpoint` owns `poll_recv` (client STUN + punch).
    ///
    /// # Errors
    /// Returns any I/O error from the underlying UDP socket.
    pub async fn pump_pre_quic(&self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            let mut storage = [0u8; 2048];
            let mut bufs = [IoSliceMut::new(&mut storage)];
            let mut metas = [RecvMeta {
                addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            }];
            match self.poll_recv_internal(cx, &mut bufs, &mut metas, true) {
                Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    fn drain_early_quic(
        &self,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.early_quic.is_empty() {
            return 0;
        }
        let mut filled = 0usize;
        while filled < buffers.len() && filled < meta.len() {
            let Some((m, pkt)) = guard.early_quic.pop_front() else {
                break;
            };
            let Some(dst_buf) = buffers.get_mut(filled) else {
                break;
            };
            let Some(dst_slice) = dst_buf.get_mut(..pkt.len()) else {
                continue;
            };
            let Some(dst_meta) = meta.get_mut(filled) else {
                break;
            };
            dst_slice.copy_from_slice(&pkt);
            *dst_meta = m;
            filled += 1;
        }
        filled
    }

    fn intercept_control_packet(
        guard: &mut DemuxState,
        addr: SocketAddr,
        data: &[u8],
        ack_replies: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) -> bool {
        // 1. Intercept matching STUN response before Quinn / Obfs sees it.
        if let Some((&[_, _, _, _, m0, m1, m2, m3, t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11], _)) =
            data.split_first_chunk::<20>()
            && [m0, m1, m2, m3] == STUN_MAGIC_COOKIE
        {
            let tx_id = [t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11];
            if let Some(waiter) = guard.stun_waiters.remove(&tx_id) {
                let _ = waiter.send((addr, data.to_vec()));
                return true;
            }
        }

        // 2. Intercept matching HYRLMv1 punch packet before Quinn / Obfs sees it.
        if (PUNCH_HEADER_LEN..=PUNCH_MAX_PACKET_LEN).contains(&data.len()) {
            for entry in &guard.punches {
                if let Some(pkt_type) = decode_punch_packet(data, &entry.nonce, &entry.obfs) {
                    if pkt_type == PunchPacketType::Hello {
                        let ack =
                            encode_punch_packet(PunchPacketType::Ack, &entry.nonce, &entry.obfs);
                        ack_replies.push((addr, ack));
                    }
                    if let Some(tx) = &entry.tx {
                        let _ = tx.try_send((addr, pkt_type));
                    }
                    return true;
                }
            }
        }
        false
    }

    fn poll_recv_internal(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        buffer_early_quic: bool,
    ) -> Poll<io::Result<usize>> {
        if !buffer_early_quic {
            let filled = self.drain_early_quic(buffers, meta);
            if filled > 0 {
                return Poll::Ready(Ok(filled));
            }
        }

        loop {
            let count = match self.inner.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(err))
                    if self.suppress_icmp.load(Ordering::Acquire)
                        && matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                        ) =>
                {
                    continue;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            if count == 0 {
                continue;
            }

            let mut out_idx = 0usize;
            let mut ack_replies: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
            let now = Instant::now();
            {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.punches.retain(|p| p.expires_at > now);

                let max_in = count.min(buffers.len()).min(meta.len());
                for i in 0..max_in {
                    let Some(&item) = meta.get(i) else {
                        break;
                    };
                    let Some(in_buf) = buffers.get(i) else {
                        break;
                    };
                    let valid_len = item.len.min(in_buf.len());
                    let Some(data) = in_buf.get(..valid_len) else {
                        continue;
                    };

                    if Self::intercept_control_packet(&mut guard, item.addr, data, &mut ack_replies)
                    {
                        continue;
                    }

                    // 3. Forward ordinary QUIC / obfuscated datagram.
                    if buffer_early_quic {
                        if guard.early_quic.len() < MAX_EARLY_QUIC_DATAGRAMS {
                            let saved_meta = RecvMeta {
                                addr: item.addr,
                                len: valid_len,
                                stride: valid_len,
                                ecn: item.ecn,
                                dst_ip: item.dst_ip,
                            };
                            guard.early_quic.push_back((saved_meta, data.to_vec()));
                        }
                        continue;
                    }

                    if i != out_idx {
                        let copied = data.to_vec();
                        let Some(dst_buf) = buffers.get_mut(out_idx) else {
                            break;
                        };
                        let Some(dst_slice) = dst_buf.get_mut(..valid_len) else {
                            continue;
                        };
                        dst_slice.copy_from_slice(&copied);
                    }
                    if let Some(dst_meta) = meta.get_mut(out_idx) {
                        let stride = item.stride.min(valid_len);
                        *dst_meta = RecvMeta {
                            addr: item.addr,
                            len: valid_len,
                            stride: if stride == 0 { valid_len } else { stride },
                            ecn: item.ecn,
                            dst_ip: item.dst_ip,
                        };
                        out_idx += 1;
                    }
                }
            }

            for (peer, ack) in ack_replies {
                let _ = self.try_send_raw(&ack, peer);
            }

            if buffer_early_quic {
                return Poll::Ready(Ok(0));
            }
            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
        }
    }
}

#[derive(Debug)]
struct DemuxPoller {
    inner: Pin<Box<dyn UdpPoller>>,
}

impl UdpPoller for DemuxPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for RealmDemuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(DemuxPoller {
            inner: Arc::clone(&self.inner).create_io_poller(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.poll_recv_internal(cx, buffers, meta, false)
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

/// Runs client/server `HYRLMv1` punch until one candidate peer responds with `Hello` or `Ack`.
pub async fn run_punch_exchange(
    demux: &Arc<RealmDemuxUdpSocket>,
    reg: &mut PunchRegistration,
    candidates: &[SocketAddr],
    nonce: &[u8; PUNCH_NONCE_LEN],
    obfs: &[u8; PUNCH_OBFS_LEN],
    timeout: Duration,
    cancel: &weneed_reality_server_flight::CancellationToken,
) -> Option<SocketAddr> {
    if candidates.is_empty() {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if Instant::now() >= deadline || cancel.is_cancelled() {
            return None;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            () = tokio::time::sleep_until(deadline.into()) => return None,
            msg = reg.rx.recv() => {
                if let Some((peer_addr, _kind)) = msg {
                    // Hello auto-Ack is already emitted by RealmDemuxUdpSocket; send one redundant Ack
                    // directly from here so peer never stalls even on lossy loopback/NAT hops.
                    let ack = encode_punch_packet(PunchPacketType::Ack, nonce, obfs);
                    let _ = demux.try_send_raw(&ack, peer_addr);
                    return Some(peer_addr);
                }
                return None;
            }
            _ = ticker.tick() => {
                for &cand in candidates {
                    let hello = encode_punch_packet(PunchPacketType::Hello, nonce, obfs);
                    let _ = demux.try_send_raw(&hello, cand);
                }
            }
            // Also pump pre-QUIC if needed; harmless Poll::Pending until a datagram arrives when called
            // before Endpoint exists (no-op if Endpoint exists only via run_punch_exchange_pre_quic).
        }
    }
}

/// Client-side punch loop that ALSO pumps `demux` when `quinn::Endpoint` has not started yet.
pub async fn run_punch_exchange_pre_quic(
    demux: &Arc<RealmDemuxUdpSocket>,
    reg: &mut PunchRegistration,
    candidates: &[SocketAddr],
    nonce: &[u8; PUNCH_NONCE_LEN],
    obfs: &[u8; PUNCH_OBFS_LEN],
    timeout: Duration,
    cancel: &weneed_reality_server_flight::CancellationToken,
) -> Option<SocketAddr> {
    if candidates.is_empty() {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if Instant::now() >= deadline || cancel.is_cancelled() {
            return None;
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            () = tokio::time::sleep_until(deadline.into()) => return None,
            msg = reg.rx.recv() => {
                if let Some((peer_addr, _kind)) = msg {
                    let ack = encode_punch_packet(PunchPacketType::Ack, nonce, obfs);
                    let _ = demux.try_send_raw(&ack, peer_addr);
                    return Some(peer_addr);
                }
                return None;
            }
            pump_res = demux.pump_pre_quic() => {
                if pump_res.is_err() {
                    return None;
                }
            }
            _ = ticker.tick() => {
                for &cand in candidates {
                    let hello = encode_punch_packet(PunchPacketType::Hello, nonce, obfs);
                    let _ = demux.try_send_raw(&hello, cand);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn hyrlmv1_roundtrip_and_tamper_rejection() {
        let nonce = [0x42u8; PUNCH_NONCE_LEN];
        let obfs = [0x99u8; PUNCH_OBFS_LEN];
        let hello = encode_punch_packet(PunchPacketType::Hello, &nonce, &obfs);
        assert!((PUNCH_HEADER_LEN..=PUNCH_MAX_PACKET_LEN).contains(&hello.len()));
        assert_eq!(decode_punch_packet(&hello, &nonce, &obfs), Some(PunchPacketType::Hello));

        let ack = encode_punch_packet(PunchPacketType::Ack, &nonce, &obfs);
        assert_eq!(decode_punch_packet(&ack, &nonce, &obfs), Some(PunchPacketType::Ack));

        let wrong_nonce = [0x43u8; PUNCH_NONCE_LEN];
        assert_eq!(decode_punch_packet(&hello, &wrong_nonce, &obfs), None);

        let wrong_obfs = [0x88u8; PUNCH_OBFS_LEN];
        assert_eq!(decode_punch_packet(&hello, &nonce, &wrong_obfs), None);

        assert_eq!(decode_punch_packet(&hello[..PUNCH_HEADER_LEN - 1], &nonce, &obfs), None);
    }

    #[test]
    fn symmetric_nat_candidate_expansion_and_family_filtering() {
        let locals = [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000)];
        let peers = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 40000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 40002),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40000),
        ];
        let cands = candidate_punch_addrs(&locals, &peers, Hysteria2RealmIpMode::Dual);
        assert!(!cands.iter().any(SocketAddr::is_ipv6));
        assert!(cands.contains(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 40001)));
        assert!(cands.contains(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 40006)));
        assert_eq!(cands.len(), 7);
    }

    #[tokio::test]
    async fn demux_socket_routes_stun_punch_and_quic_separately() {
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = std_sock.local_addr().unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let abstract_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, std_sock).unwrap();
        let demux = RealmDemuxUdpSocket::wrap(abstract_sock);

        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender_addr = sender.local_addr().unwrap();

        let tx_id = [7u8; 12];
        let mut stun_rx = demux.register_stun(tx_id);
        let nonce = [0x11u8; 16];
        let obfs = [0x22u8; 32];
        let mut punch_reg = demux.register_punch(nonce, obfs, Duration::from_secs(5));

        // 1. Send STUN response + punch Hello + QUIC payload from sender.
        let mut stun_resp = vec![0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
        stun_resp.extend_from_slice(&tx_id);
        sender.send_to(&stun_resp, recv_addr).await.unwrap();

        let hello_pkt = encode_punch_packet(PunchPacketType::Hello, &nonce, &obfs);
        sender.send_to(&hello_pkt, recv_addr).await.unwrap();

        let quic_payload = b"\xc3QUIC_FAKE_INITIAL_PAYLOAD";
        sender.send_to(quic_payload, recv_addr).await.unwrap();

        // Poll via Quinn AsyncUdpSocket::poll_recv until QUIC packet arrives.
        let got_quic = std::future::poll_fn(|cx| {
            let mut buf = [0u8; 2048];
            let mut slice = [IoSliceMut::new(&mut buf)];
            let mut metas = [RecvMeta {
                addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            }];
            match demux.poll_recv(cx, &mut slice, &mut metas) {
                Poll::Ready(Ok(n)) => Poll::Ready(Ok((n, metas[0].addr, slice[0][..metas[0].len].to_vec()))),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();

        assert_eq!(got_quic.0, 1);
        assert_eq!(got_quic.1, sender_addr);
        assert_eq!(got_quic.2, quic_payload);

        let (stun_from, _) = stun_rx.try_recv().unwrap();
        assert_eq!(stun_from, sender_addr);

        let (punch_from, pkt_type) = punch_reg.rx.try_recv().unwrap();
        assert_eq!(punch_from, sender_addr);
        assert_eq!(pkt_type, PunchPacketType::Hello);

        // Auto-Ack should have been sent back to sender!
        let mut ack_buf = [0u8; 2048];
        let (n, ack_from) = tokio::time::timeout(Duration::from_secs(2), sender.recv_from(&mut ack_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack_from, recv_addr);
        assert_eq!(decode_punch_packet(&ack_buf[..n], &nonce, &obfs), Some(PunchPacketType::Ack));
    }
}
