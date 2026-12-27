// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 UDP obfuscation (`Salamander` and `Gecko`) wrapped over `quinn::AsyncUdpSocket`.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use quinn::udp::{EcnCodepoint, RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use weneed_config_adapter::Hysteria2Obfs;
use zeroize::Zeroizing;

use super::blake2b::blake2b_256;

const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_KEY_LEN: usize = 32;
const GECKO_FLAG_FRAGMENT: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_MAX_PACKET_LEN: usize = 2048;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_PER_SOURCE: usize = 8;
const GECKO_MAX_TOTAL: usize = 4096;
const MAX_PENDING_TX_DATAGRAMS: usize = 128;

fn fill_random(buf: &mut [u8]) {
    let rng = SystemRandom::new();
    if rng.fill(buf).is_err() {
        for (idx, byte) in buf.iter_mut().enumerate() {
            *byte = u8::try_from(idx & 0xff)
                .unwrap_or(0)
                .wrapping_mul(131)
                .wrapping_add(0x5a);
        }
    }
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    fill_random(&mut b);
    u32::from_be_bytes(b)
}

#[derive(Clone)]
pub struct SalamanderObfs {
    psk: Zeroizing<Box<[u8]>>,
}

impl std::fmt::Debug for SalamanderObfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderObfs")
            .field("psk", &"[REDACTED]")
            .finish()
    }
}

impl SalamanderObfs {
    /// Creates a new `Salamander` obfuscator from a pre-shared password.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] if `password` is shorter than 4 bytes.
    pub fn new(password: &str) -> io::Result<Self> {
        let raw = password.as_bytes();
        if raw.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "salamander obfs password must be at least 4 bytes",
            ));
        }
        Ok(Self {
            psk: Zeroizing::new(raw.to_vec().into_boxed_slice()),
        })
    }

    fn key_for_salt(&self, salt: [u8; SALAMANDER_SALT_LEN]) -> [u8; SALAMANDER_KEY_LEN] {
        let mut input = Vec::with_capacity(self.psk.len() + SALAMANDER_SALT_LEN);
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(&salt);
        blake2b_256(&input)
    }

    #[must_use]
    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        fill_random(&mut salt);
        let key = self.key_for_salt(salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        for (&b, &k) in payload.iter().zip(key.iter().cycle()) {
            out.push(b ^ k);
        }
        out
    }

    #[must_use]
    pub fn deobfuscate(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let (salt, body) = wire.split_first_chunk::<SALAMANDER_SALT_LEN>()?;
        if body.is_empty() {
            return None;
        }
        let key = self.key_for_salt(*salt);
        let mut out = Vec::with_capacity(body.len());
        for (&b, &k) in body.iter().zip(key.iter().cycle()) {
            out.push(b ^ k);
        }
        Some(out)
    }
}

#[derive(Clone, Copy, Debug)]
struct GeckoFrameHeader {
    msg_id: u8,
    chunk_idx: u8,
    total_chunks: u8,
    pad_len: u16,
}

impl GeckoFrameHeader {
    fn encode(self, chunk: &[u8]) -> Vec<u8> {
        let pad_len = usize::from(self.pad_len);
        let mut out = Vec::with_capacity(GECKO_HEADER_LEN + pad_len + chunk.len());
        out.push(GECKO_FLAG_FRAGMENT);
        out.push(self.msg_id);
        out.push((self.chunk_idx << 4) | (self.total_chunks & 0x0f));
        out.extend_from_slice(&self.pad_len.to_be_bytes());
        if pad_len > 0 {
            let pad_start = out.len();
            out.resize(pad_start + pad_len, 0);
            if let Some(pad_slice) = out.get_mut(pad_start..) {
                fill_random(pad_slice);
            }
        }
        out.extend_from_slice(chunk);
        out
    }

    fn decode(raw: &[u8]) -> Option<(Self, &[u8])> {
        let (&[flags, msg_id, chunk_meta, p0, p1], rest) =
            raw.split_first_chunk::<GECKO_HEADER_LEN>()?;
        if (flags & GECKO_FLAG_FRAGMENT) == 0 {
            return None;
        }
        let chunk_idx = chunk_meta >> 4;
        let total_chunks = chunk_meta & 0x0f;
        let pad_len = u16::from_be_bytes([p0, p1]);
        if usize::from(total_chunks) < GECKO_MIN_CHUNKS
            || usize::from(total_chunks) > GECKO_MAX_CHUNKS
            || chunk_idx >= total_chunks
        {
            return None;
        }
        let body = rest.get(usize::from(pad_len)..)?;
        Some((
            Self {
                msg_id,
                chunk_idx,
                total_chunks,
                pad_len,
            },
            body,
        ))
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct ReassemblyKey {
    addr: SocketAddr,
    msg_id: u8,
}

struct PartialMessage {
    total_chunks: u8,
    chunks: [Option<Vec<u8>>; GECKO_MAX_CHUNKS],
    received_count: u8,
    total_len: usize,
    created: Instant,
}

#[derive(Default)]
struct GeckoReassemblyTable {
    entries: HashMap<ReassemblyKey, PartialMessage>,
    per_source: HashMap<SocketAddr, usize>,
    last_gc: Option<Instant>,
}

impl GeckoReassemblyTable {
    fn cleanup_expired(&mut self, now: Instant) {
        if let Some(last) = self.last_gc
            && now.saturating_duration_since(last) < Duration::from_secs(2)
        {
            return;
        }
        self.last_gc = Some(now);
        self.entries.retain(|key, entry| {
            if now.saturating_duration_since(entry.created) > GECKO_REASSEMBLY_TTL {
                if let Some(cnt) = self.per_source.get_mut(&key.addr) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.per_source.remove(&key.addr);
                    }
                }
                false
            } else {
                true
            }
        });
    }

    fn accept_chunk(&mut self, addr: SocketAddr, hdr: GeckoFrameHeader, chunk: &[u8]) -> Option<Vec<u8>> {
        let now = Instant::now();
        self.cleanup_expired(now);
        let key = ReassemblyKey {
            addr,
            msg_id: hdr.msg_id,
        };
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.total_chunks != hdr.total_chunks {
                return None;
            }
            let c_idx = usize::from(hdr.chunk_idx);
            let slot = existing.chunks.get_mut(c_idx)?;
            if slot.is_some() {
                return None;
            }
            if existing.total_len.saturating_add(chunk.len()) > GECKO_MAX_PACKET_LEN {
                return None;
            }
            existing.total_len += chunk.len();
            *slot = Some(chunk.to_vec());
            existing.received_count += 1;
            if existing.received_count < existing.total_chunks {
                return None;
            }
            let completed = self.entries.remove(&key)?;
            if let Some(cnt) = self.per_source.get_mut(&addr) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.per_source.remove(&addr);
                }
            }
            let mut out = Vec::with_capacity(completed.total_len);
            for part in completed
                .chunks
                .into_iter()
                .take(usize::from(completed.total_chunks))
                .flatten()
            {
                out.extend_from_slice(&part);
            }
            return Some(out);
        }

        if self.entries.len() >= GECKO_MAX_TOTAL {
            return None;
        }
        if self.per_source.get(&addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
            return None;
        }
        if chunk.len() > GECKO_MAX_PACKET_LEN {
            return None;
        }
        let mut chunks: [Option<Vec<u8>>; GECKO_MAX_CHUNKS] = Default::default();
        let slot = chunks.get_mut(usize::from(hdr.chunk_idx))?;
        *slot = Some(chunk.to_vec());
        self.entries.insert(
            key,
            PartialMessage {
                total_chunks: hdr.total_chunks,
                chunks,
                received_count: 1,
                total_len: chunk.len(),
                created: now,
            },
        );
        *self.per_source.entry(addr).or_insert(0) += 1;
        None
    }
}

pub struct GeckoObfs {
    salamander: SalamanderObfs,
    min_pkt: usize,
    max_pkt: usize,
    msg_id: AtomicU8,
    reassembly: Mutex<GeckoReassemblyTable>,
}

impl std::fmt::Debug for GeckoObfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeckoObfs")
            .field("min_pkt", &self.min_pkt)
            .field("max_pkt", &self.max_pkt)
            .finish_non_exhaustive()
    }
}

impl GeckoObfs {
    /// Creates a new `Gecko` fragmenting obfuscator.
    ///
    /// # Errors
    /// Returns an error if the underlying `Salamander` password is invalid.
    pub fn new(password: &str, min_pkt: u16, max_pkt: u16) -> io::Result<Self> {
        let salamander = SalamanderObfs::new(password)?;
        Ok(Self {
            salamander,
            min_pkt: usize::from(min_pkt),
            max_pkt: usize::from(max_pkt),
            msg_id: AtomicU8::new(0),
            reassembly: Mutex::new(GeckoReassemblyTable::default()),
        })
    }

    fn random_pad_len(&self, chunk_len: usize) -> u16 {
        let base = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + chunk_len;
        let lo = self.min_pkt.max(base);
        if lo > self.max_pkt {
            return 0;
        }
        let span = self.max_pkt - lo + 1;
        let extra = (random_u32() as usize) % span;
        u16::try_from((lo - base) + extra).unwrap_or(u16::MAX)
    }

    fn obfuscate_packet(&self, payload: &[u8]) -> Vec<Vec<u8>> {
        let Some(&first) = payload.first() else {
            return Vec::new();
        };
        if (first & GECKO_FLAG_FRAGMENT) == 0 || payload.len() < GECKO_MIN_CHUNKS {
            return vec![self.salamander.obfuscate(payload)];
        }
        let max_chunks = GECKO_MAX_CHUNKS.min(payload.len());
        let span = (max_chunks - GECKO_MIN_CHUNKS) + 1;
        let chunks = GECKO_MIN_CHUNKS + ((random_u32() as usize) % span);
        let chunk_size = payload.len() / chunks;
        let msg_id = self.msg_id.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(chunks);
        for idx in 0..chunks {
            let start = idx * chunk_size;
            let end = if idx + 1 == chunks {
                payload.len()
            } else {
                start + chunk_size
            };
            let Some(chunk) = payload.get(start..end) else {
                break;
            };
            let pad_len = self.random_pad_len(chunk.len());
            let frame = GeckoFrameHeader {
                msg_id,
                chunk_idx: u8::try_from(idx).unwrap_or(0),
                total_chunks: u8::try_from(chunks).unwrap_or(2),
                pad_len,
            }
            .encode(chunk);
            out.push(self.salamander.obfuscate(&frame));
        }
        out
    }

    fn deobfuscate_packet(&self, addr: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        let plain = self.salamander.deobfuscate(wire)?;
        let &first = plain.first()?;
        if (first & GECKO_FLAG_FRAGMENT) == 0 {
            return Some(plain);
        }
        let (hdr, chunk) = GeckoFrameHeader::decode(&plain)?;
        self.reassembly
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accept_chunk(addr, hdr, chunk)
    }
}

#[derive(Debug)]
enum ObfsMode {
    Salamander(SalamanderObfs),
    Gecko(GeckoObfs),
}

impl ObfsMode {
    fn from_plan(plan: &Hysteria2Obfs) -> io::Result<Option<Self>> {
        match plan {
            Hysteria2Obfs::None => Ok(None),
            Hysteria2Obfs::Salamander { password } => {
                Ok(Some(Self::Salamander(SalamanderObfs::new(password)?)))
            }
            Hysteria2Obfs::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => Ok(Some(Self::Gecko(GeckoObfs::new(
                password,
                *min_packet_size,
                *max_packet_size,
            )?))),
        }
    }

    fn obfuscate_packet(&self, payload: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Self::Salamander(sm) => vec![sm.obfuscate(payload)],
            Self::Gecko(gk) => gk.obfuscate_packet(payload),
        }
    }

    fn deobfuscate_packet(&self, addr: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Salamander(sm) => sm.deobfuscate(wire),
            Self::Gecko(gk) => gk.deobfuscate_packet(addr, wire),
        }
    }
}

#[derive(Debug)]
struct QueuedDatagram {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    src_ip: Option<std::net::IpAddr>,
    contents: Vec<u8>,
}

/// [`quinn::AsyncUdpSocket`] wrapper applying `Salamander` or `Gecko` packet obfuscation.
///
/// Must sit below [`weneed_quic_transport::MultiSocketUdpAdapter`] on server endpoints so synthetic
/// multi-socket ULA route tags never leak into UDP wire bytes.
#[derive(Debug)]
pub struct ObfsUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mode: ObfsMode,
    pending_tx: Mutex<VecDeque<QueuedDatagram>>,
}

impl ObfsUdpSocket {
    /// Conditionally wraps `inner` when `plan` configures `salamander` or `gecko`.
    ///
    /// # Errors
    /// Returns an error if the configured obfuscation parameters are invalid.
    pub fn wrap_if_configured(
        inner: Arc<dyn AsyncUdpSocket>,
        plan: &Hysteria2Obfs,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let Some(mode) = ObfsMode::from_plan(plan)? else {
            return Ok(inner);
        };
        Ok(Arc::new(Self {
            inner,
            mode,
            pending_tx: Mutex::new(VecDeque::new()),
        }))
    }

    fn flush_pending(&self) -> io::Result<()> {
        let mut queue = self
            .pending_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(front) = queue.front() {
            let transmit = Transmit {
                destination: front.destination,
                ecn: front.ecn,
                contents: &front.contents,
                segment_size: None,
                src_ip: front.src_ip,
            };
            match self.inner.try_send(&transmit) {
                Ok(()) => {
                    queue.pop_front();
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Err(err);
                }
                Err(err) => {
                    queue.clear();
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

struct ObfsPoller {
    inner: Pin<Box<dyn UdpPoller>>,
}

impl std::fmt::Debug for ObfsPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObfsPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for ObfsPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for ObfsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObfsPoller {
            inner: Arc::clone(&self.inner).create_io_poller(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.flush_pending()?;
        {
            let queue = self
                .pending_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if queue.len() >= MAX_PENDING_TX_DATAGRAMS {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }

        let segment = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len());
        let step = segment.unwrap_or(transmit.contents.len().max(1));

        let mut chunks_to_send = Vec::new();
        for segment_slice in transmit.contents.chunks(step) {
            let mut enc = self.mode.obfuscate_packet(segment_slice);
            chunks_to_send.append(&mut enc);
        }
        if chunks_to_send.is_empty() {
            return Ok(());
        }

        let mut iter = chunks_to_send.into_iter().peekable();
        while let Some(chunk) = iter.next() {
            let out = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &chunk,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            match self.inner.try_send(&out) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let mut queue = self
                        .pending_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !queue.is_empty() || iter.peek().is_some() {
                        queue.push_back(QueuedDatagram {
                            destination: transmit.destination,
                            ecn: transmit.ecn,
                            src_ip: transmit.src_ip,
                            contents: chunk,
                        });
                        for rem in iter {
                            if queue.len() < MAX_PENDING_TX_DATAGRAMS {
                                queue.push_back(QueuedDatagram {
                                    destination: transmit.destination,
                                    ecn: transmit.ecn,
                                    src_ip: transmit.src_ip,
                                    contents: rem,
                                });
                            }
                        }
                        // At least one chunk was already transmitted or queued on the wire;
                        // report Ok(()) so Quinn does not re-transmit the packet under a new msgID.
                        return Ok(());
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let _ = self.flush_pending();
        loop {
            let count = match self.inner.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            if count == 0 {
                continue;
            }
            // Snapshot all inner inputs before writing outputs so de-aggregated coalesced
            // (GRO/URO) frames cannot overwrite unread meta or buffers slots in place.
            let max_in = count.min(buffers.len()).min(meta.len());
            let mut snapshots: Vec<(RecvMeta, Vec<u8>)> = Vec::with_capacity(max_in);
            for (m_ref, byte_slice_buf) in meta.iter().zip(buffers.iter()).take(max_in) {
                let item_snapshot = *m_ref;
                let valid_len = item_snapshot.len.min(byte_slice_buf.len());
                let chunk_bytes = byte_slice_buf.get(..valid_len).unwrap_or(&byte_slice_buf[..]).to_vec();
                snapshots.push((item_snapshot, chunk_bytes));
            }

            let mut out_idx = 0usize;
            'deliver: for (src_meta, packet_data) in &snapshots {
                let stride = if src_meta.stride > 0 && src_meta.stride < packet_data.len() { src_meta.stride } else { packet_data.len() };
                if stride == 0 {
                    continue;
                }
                for chunk in packet_data.chunks(stride) {
                    if let Some(plain) = self.mode.deobfuscate_packet(src_meta.addr, chunk) {
                        if out_idx >= buffers.len() || out_idx >= meta.len() {
                            break 'deliver;
                        }
                        let Some(dst_buf) = buffers.get_mut(out_idx) else {
                            break 'deliver;
                        };
                        let Some(dst_slice) = dst_buf.get_mut(..plain.len()) else {
                            continue;
                        };
                        let Some(dst_meta) = meta.get_mut(out_idx) else {
                            break 'deliver;
                        };
                        dst_slice.copy_from_slice(&plain);
                        *dst_meta = RecvMeta {
                            addr: src_meta.addr,
                            len: plain.len(),
                            stride: plain.len(),
                            ecn: src_meta.ecn,
                            dst_ip: src_meta.dst_ip,
                        };
                        out_idx += 1;
                    }
                }
            }
            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip_and_short_drop() {
        assert!(SalamanderObfs::new("abc").is_err());
        let obfs = SalamanderObfs::new("secret-psk-1").unwrap();
        let plain = b"\xc0\x00\x00\x00\x01Hysteria2 QUIC Initial payload";
        let wire1 = obfs.obfuscate(plain);
        let wire2 = obfs.obfuscate(plain);
        assert_eq!(wire1.len(), plain.len() + 8);
        assert_ne!(wire1, wire2);
        assert_eq!(obfs.deobfuscate(&wire1).unwrap(), plain);
        assert_eq!(obfs.deobfuscate(&wire2).unwrap(), plain);
        assert!(obfs.deobfuscate(&[0u8; 8]).is_none());
    }

    #[test]
    fn gecko_fragments_long_header_and_passes_short_header() {
        let sender = GeckoObfs::new("gecko-secret-pass", 512, 1200).unwrap();
        let receiver = GeckoObfs::new("gecko-secret-pass", 512, 1200).unwrap();
        let peer: SocketAddr = "127.0.0.1:44333".parse().unwrap();

        let mut long_pkt = vec![0x80u8; 1100];
        long_pkt[0] = 0xc3;
        let chunks = sender.obfuscate_packet(&long_pkt);
        assert!((GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&chunks.len()));
        for c in &chunks {
            assert!(c.len() >= 512 && c.len() <= 1200);
        }
        let mut decoded = None;
        for c in &chunks {
            if let Some(pkt) = receiver.deobfuscate_packet(peer, c) {
                decoded = Some(pkt);
            }
        }
        assert_eq!(decoded.as_deref(), Some(long_pkt.as_slice()));

        // Short header passes in 1 datagram still protected by Salamander.
        let mut short_pkt = vec![0x42u8; 200];
        short_pkt[0] = 0x41;
        let short_chunks = sender.obfuscate_packet(&short_pkt);
        assert_eq!(short_chunks.len(), 1);
        assert_eq!(
            receiver.deobfuscate_packet(peer, &short_chunks[0]).as_deref(),
            Some(short_pkt.as_slice())
        );
    }
}

#[cfg(test)]
#[path = "../unit_tests/obfs_gro_poll_recv_tests.rs"]
mod obfs_gro_poll_recv_tests;
