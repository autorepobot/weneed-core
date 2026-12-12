// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS listeners backed by the instance-owned QUIC endpoint.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use quinn::{Connection, ReadExactError, RecvStream, SendStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use weneed_config_adapter::{InboundAccessControl, RawTlsServerPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Network;

use crate::shadowsocks_crypto::AesEcbBlockCipher;
use crate::tls_client_auth::ClientCertificateAdmission;
use crate::tun_dns::{TunDns, has_doq_keepalive};
use crate::{RawTlsConfigError, SocksListenerPolicy};

const FIN_GRACE: Duration = Duration::from_secs(2);
const DANGLING_STREAM_LIMIT: usize = 3;
const PROTOCOL_ERROR: u32 = 2;
const CANCELLED: u32 = 3;

const ECH_QUIC_V1: u32 = 0x0000_0001;
const ECH_QUIC_V2: u32 = 0x6b33_43cf;
const ECH_QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const ECH_QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];
const MAX_ECH_CACHE_ENTRIES: usize = 512;
const MAX_ECH_CRYPTO_BYTES: usize = 16 * 1024;
const ECH_CACHE_TTL: Duration = Duration::from_secs(10);
const ECH_MULTI_PACKET_WAIT: Duration = Duration::from_millis(50);

struct EchFixedKeyLen(usize);

impl KeyType for EchFixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn ech_hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Result<(), ()> {
    let Ok(out_len) = u16::try_from(out.len()) else {
        return Err(());
    };
    let Ok(label_len) = u8::try_from(label.len()) else {
        return Err(());
    };
    let mut info = Vec::with_capacity(4 + label.len());
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(label);
    info.push(0);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, EchFixedKeyLen(out.len()))
        .map_err(|_| ())?;
    okm.fill(out).map_err(|_| ())
}

fn derive_ech_quic_initial_keys(
    version: u32,
    dcid: &[u8],
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let (salt_bytes, key_label, iv_label, hp_label) = match version {
        ECH_QUIC_V1 => (
            &ECH_QUIC_V1_INITIAL_SALT,
            b"tls13 quic key".as_slice(),
            b"tls13 quic iv".as_slice(),
            b"tls13 quic hp".as_slice(),
        ),
        ECH_QUIC_V2 => (
            &ECH_QUIC_V2_INITIAL_SALT,
            b"tls13 quicv2 key".as_slice(),
            b"tls13 quicv2 iv".as_slice(),
            b"tls13 quicv2 hp".as_slice(),
        ),
        _ => return None,
    };
    let initial_prk = Salt::new(HKDF_SHA256, salt_bytes).extract(dcid);
    let mut client_secret = [0u8; 32];
    ech_hkdf_expand_label(&initial_prk, b"tls13 client in", &mut client_secret).ok()?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    ech_hkdf_expand_label(&client_prk, key_label, &mut key).ok()?;
    ech_hkdf_expand_label(&client_prk, iv_label, &mut iv).ok()?;
    ech_hkdf_expand_label(&client_prk, hp_label, &mut hp).ok()?;
    Some((key, iv, hp))
}

fn read_ech_quic_varint(input: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *input.get(*cursor)?;
    let len = 1_usize << (first >> 6);
    let end = cursor.checked_add(len)?;
    let slice = input.get(*cursor..end)?;
    let mut buf = [0u8; 8];
    let start = 8_usize.checked_sub(len)?;
    let dest = buf.get_mut(start..)?;
    dest.copy_from_slice(slice);
    if let Some(msb) = dest.first_mut() {
        *msb &= 0x3f;
    }
    *cursor = end;
    Some(u64::from_be_bytes(buf))
}

fn decrypt_ech_quic_initial_packet(
    packet: &[u8],
    version: u32,
    dcid: &[u8],
    pn_offset: usize,
) -> Option<Vec<u8>> {
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let sample: [u8; 16] = packet.get(sample_start..sample_end)?.try_into().ok()?;
    let (key, iv, hp_key) = derive_ech_quic_initial_keys(version, dcid)?;

    let hp_cipher = AesEcbBlockCipher::new(&hp_key).ok()?;
    let mask = hp_cipher.encrypt_block(sample);

    let first_byte = (*packet.first()?) ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_byte & 0x03) + 1;
    let payload_start = pn_offset.checked_add(pn_len)?;
    if payload_start.checked_add(16)? > packet.len() {
        return None;
    }

    let mut header = packet.get(..payload_start)?.to_vec();
    if let Some(h0) = header.first_mut() {
        *h0 = first_byte;
    }
    let mut pn_be = [0u8; 8];
    for idx in 0..pn_len {
        let pkt_byte = *packet.get(pn_offset + idx)?;
        let mask_byte = *mask.get(1 + idx)?;
        let b = pkt_byte ^ mask_byte;
        *header.get_mut(pn_offset + idx)? = b;
        *pn_be.get_mut(8 - pn_len + idx)? = b;
    }

    let mut nonce = iv;
    for (n, p) in nonce[4..].iter_mut().zip(&pn_be) {
        *n ^= *p;
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = packet.get(payload_start..)?.to_vec();
    let plain_len = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header.as_slice()),
            &mut buf,
        )
        .ok()?
        .len();
    buf.truncate(plain_len);
    Some(buf)
}

#[derive(Default)]
struct EchCryptoAssembler {
    chunks: BTreeMap<usize, Vec<u8>>,
    contiguous: Vec<u8>,
}

impl EchCryptoAssembler {
    fn insert(&mut self, offset: usize, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(end) = offset.checked_add(data.len()) else {
            return false;
        };
        if end > MAX_ECH_CRYPTO_BYTES {
            return false;
        }
        if end <= self.contiguous.len() {
            return true;
        }
        if offset <= self.contiguous.len() {
            let skip = self.contiguous.len() - offset;
            if let Some(tail) = data.get(skip..) {
                self.contiguous.extend_from_slice(tail);
            }
            self.drain_queued();
            return true;
        }
        self.chunks.entry(offset).or_insert_with(|| data.to_vec());
        true
    }

    fn drain_queued(&mut self) {
        loop {
            let cur_len = self.contiguous.len();
            let Some(&next_off) = self.chunks.keys().next() else {
                break;
            };
            if next_off > cur_len {
                break;
            }
            let chunk = self.chunks.remove(&next_off).unwrap_or_default();
            if next_off + chunk.len() > cur_len {
                let skip = cur_len - next_off;
                if let Some(tail) = chunk.get(skip..) {
                    self.contiguous.extend_from_slice(tail);
                }
            }
        }
    }

    fn complete_tls_records(&self) -> Option<Vec<u8>> {
        let &[hs_type, h1, h2, h3] = self.contiguous.first_chunk::<4>()?;
        if hs_type != 1 {
            return None;
        }
        let hs_len = (usize::from(h1) << 16) | (usize::from(h2) << 8) | usize::from(h3);
        let total = 4usize.checked_add(hs_len)?;
        let handshake = self.contiguous.get(..total)?;
        let mut out = Vec::with_capacity(handshake.len() + 10);
        for chunk in handshake.chunks(16_384) {
            let len_u16 = u16::try_from(chunk.len()).ok()?;
            out.push(22);
            out.push(0x03);
            out.push(0x01);
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(chunk);
        }
        Some(out)
    }
}

fn collect_ech_quic_crypto_frames(plaintext: &[u8], assembler: &mut EchCryptoAssembler) -> bool {
    let mut cur = 0_usize;
    let mut saw_crypto = false;
    while cur < plaintext.len() {
        let Some(frame_type) = read_ech_quic_varint(plaintext, &mut cur) else {
            return saw_crypto;
        };
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                let Some(_largest) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(_delay) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(count) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(_first_range) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                for _ in 0..count {
                    let Some(_gap) = read_ech_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_range) = read_ech_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                }
                if frame_type == 0x03 {
                    let Some(_ect0) = read_ech_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_ect1) = read_ech_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_ce) = read_ech_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                }
            }
            0x06 => {
                let Some(offset_u64) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(len_u64) = read_ech_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let (Ok(offset), Ok(len)) =
                    (usize::try_from(offset_u64), usize::try_from(len_u64))
                else {
                    return saw_crypto;
                };
                let Some(end) = cur.checked_add(len) else {
                    return saw_crypto;
                };
                let Some(slice) = plaintext.get(cur..end) else {
                    return saw_crypto;
                };
                if !assembler.insert(offset, slice) {
                    return saw_crypto;
                }
                saw_crypto = true;
                cur = end;
            }
            _ => break,
        }
    }
    saw_crypto
}

struct QuicEchCacheEntry {
    assembler: EchCryptoAssembler,
    completed_records: Option<Vec<u8>>,
    updated_at: std::time::Instant,
}

/// Bounded per-endpoint cache observing QUIC v1/v2 Initial packets to extract TLS `ClientHello`
/// records for multi-key ECH selection before `quinn::Incoming::accept_with` (`B-06`).
pub(crate) struct QuicEchHelloCache {
    entries: Mutex<HashMap<Vec<u8>, QuicEchCacheEntry>>,
    notify: Notify,
}

impl QuicEchHelloCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            notify: Notify::new(),
        }
    }

    pub(crate) fn observe_datagram(&self, datagram: &[u8]) {
        let mut offset = 0_usize;
        while let Some(slice) = datagram.get(offset..) {
            let Some(&[first, v0, v1, v2, v3]) = slice.first_chunk::<5>() else {
                break;
            };
            if slice.len() < 7 || (first & 0x80) == 0 {
                break;
            }
            let version = u32::from_be_bytes([v0, v1, v2, v3]);
            let is_initial = match version {
                ECH_QUIC_V1 => ((first & 0x30) >> 4) == 0x00,
                ECH_QUIC_V2 => ((first & 0x30) >> 4) == 0x01,
                _ => false,
            };
            let mut cur = 5_usize;
            let Some(&dcid_len_u8) = slice.get(cur) else {
                break;
            };
            cur += 1;
            let dcid_len = usize::from(dcid_len_u8);
            if dcid_len > 20 {
                break;
            }
            let Some(dcid_end) = cur.checked_add(dcid_len) else {
                break;
            };
            let Some(dcid) = slice.get(cur..dcid_end) else {
                break;
            };
            cur = dcid_end;
            let Some(&scid_len_u8) = slice.get(cur) else {
                break;
            };
            cur += 1;
            let scid_len = usize::from(scid_len_u8);
            if scid_len > 20 || cur.saturating_add(scid_len) > slice.len() {
                break;
            }
            cur += scid_len;
            if is_initial {
                let Some(token_len_u64) = read_ech_quic_varint(slice, &mut cur) else {
                    break;
                };
                let Ok(token_len) = usize::try_from(token_len_u64) else {
                    break;
                };
                if cur.saturating_add(token_len) > slice.len() {
                    break;
                }
                cur += token_len;
            }
            let Some(payload_len_u64) = read_ech_quic_varint(slice, &mut cur) else {
                break;
            };
            let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                break;
            };
            let pn_offset = cur;
            let Some(pkt_end) = pn_offset.checked_add(payload_len) else {
                break;
            };
            let Some(pkt_slice) = slice.get(..pkt_end) else {
                break;
            };

            if is_initial
                && let Some(plaintext) =
                    decrypt_ech_quic_initial_packet(pkt_slice, version, dcid, pn_offset)
            {
                self.record_initial_plaintext(dcid, &plaintext);
            }

            offset += pkt_end;
        }
    }

    fn record_initial_plaintext(&self, dcid: &[u8], plaintext: &[u8]) {
        let mut completed_now = false;
        let now = std::time::Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_ECH_CACHE_ENTRIES && !guard.contains_key(dcid) {
            guard.retain(|_, v| now.saturating_duration_since(v.updated_at) <= ECH_CACHE_TTL);
            if guard.len() >= MAX_ECH_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.updated_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        let entry = guard.entry(dcid.to_vec()).or_insert_with(|| QuicEchCacheEntry {
            assembler: EchCryptoAssembler::default(),
            completed_records: None,
            updated_at: now,
        });
        entry.updated_at = now;
        if entry.completed_records.is_none()
            && collect_ech_quic_crypto_frames(plaintext, &mut entry.assembler)
            && let Some(records) = entry.assembler.complete_tls_records()
        {
            entry.completed_records = Some(records);
            completed_now = true;
        }
        drop(guard);
        if completed_now {
            self.notify.notify_waiters();
        }
    }

    pub(crate) async fn take_or_wait(&self, dcid: &[u8]) -> Option<Vec<u8>> {
        let deadline = Instant::now() + ECH_MULTI_PACKET_WAIT;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut guard = self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard.get(dcid)?;
                if entry.completed_records.is_some() {
                    return guard.remove(dcid).and_then(|e| e.completed_records);
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let mut guard = self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                return guard.remove(dcid).and_then(|e| e.completed_records);
            }
        }
    }
}

pub(crate) fn server_config_has_ech(cfg: &Arc<rustls::ServerConfig>) -> bool {
    cfg.ech_config.is_some()
        || crate::raw_tls_config::lookup_server_config_extras(cfg)
            .is_some_and(|e| e.watched_ech.is_some() || e.inline_ech.is_some())
}

pub(crate) struct QuicEchPeekUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    cache: Arc<QuicEchHelloCache>,
}

impl QuicEchPeekUdpSocket {
    pub(crate) fn wrap(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        cache: Arc<QuicEchHelloCache>,
    ) -> Arc<dyn quinn::AsyncUdpSocket> {
        Arc::new(Self { inner, cache })
    }
}

impl std::fmt::Debug for QuicEchPeekUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicEchPeekUdpSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl quinn::AsyncUdpSocket for QuicEchPeekUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, buffers, meta);
        if let std::task::Poll::Ready(Ok(count)) = &poll {
            let max_items = (*count).min(buffers.len()).min(meta.len());
            for i in 0..max_items {
                let (Some(buf), Some(item)) = (buffers.get(i), meta.get(i)) else {
                    break;
                };
                let total_len = item.len.min(buf.len());
                if total_len == 0 {
                    continue;
                }
                let stride = if item.stride == 0 {
                    total_len
                } else {
                    item.stride.min(total_len)
                };
                if let Some(filled) = buf.get(..total_len) {
                    for datagram in filled.chunks(stride) {
                        self.cache.observe_datagram(datagram);
                    }
                }
            }
        }
        poll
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

#[derive(Clone)]
pub enum QuicDnsApplication {
    Doq,
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3(Arc<weneed_config_adapter::NativeDohInboundPlan>),
}

pub struct QuicDnsConfig {
    server: quinn::ServerConfig,
    shutdown_timeout: Duration,
    limits: Arc<Limits>,
    application: QuicDnsApplication,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
}

struct Limits {
    parents: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    handshake_timeout: Duration,
    query_timeout: Duration,
    max_streams: usize,
    max_pending_handshakes: usize,
    tls: crate::raw_tls_config::PreparedServerTls,
    base_transport: Arc<quinn::TransportConfig>,
    acl: Option<Arc<InboundAccessControl>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    memory_cost: u64,
    ech_cache: Option<Arc<QuicEchHelloCache>>,
}

impl Limits {
    fn client_admission(
        &self,
        connection: &Connection,
    ) -> Result<ClientCertificateAdmission, crate::tls_client_auth::ClientCertRejected> {
        if self.tls.client_auth.is_none() {
            return Ok(ClientCertificateAdmission::default());
        }
        let peer = connection
            .peer_identity()
            .map(|peer| {
                peer.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .map_err(|_| crate::tls_client_auth::ClientCertRejected)
            })
            .transpose()?;
        self.tls
            .client_admission(peer.as_deref().map(Vec::as_slice))
    }
}

impl QuicDnsConfig {
    /// Prepares a QUIC DNS listener configuration using default QUIC transport settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if the server TLS or QUIC crypto configuration is invalid.
    pub fn prepare(
        tls: &RawTlsServerPlan,
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        application: QuicDnsApplication,
    ) -> Result<Self, RawTlsConfigError> {
        Self::prepare_with_quic(
            tls,
            policy,
            query_timeout,
            application,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
        )
    }

    /// Prepares a QUIC DNS listener configuration with explicit QUIC transport settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if the server TLS or QUIC crypto configuration is invalid.
    pub fn prepare_with_quic(
        tls: &RawTlsServerPlan,
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        application: QuicDnsApplication,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, RawTlsConfigError> {
        Self::prepare_with_quic_and_timeout(tls, policy, query_timeout, application, quic, None)
    }

    /// Prepares a QUIC DNS listener configuration with an optional handshake timeout override.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if the server TLS or QUIC crypto configuration is invalid.
    pub fn prepare_with_quic_and_timeout(
        tls: &RawTlsServerPlan,
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        application: QuicDnsApplication,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        handshake_timeout_override: Option<Duration>,
    ) -> Result<Self, RawTlsConfigError> {
        let resource_budgets = crate::connection_budget::current_resource_budgets();
        let listener_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        Self::prepare_with_quic_and_budgets(
            tls,
            policy,
            query_timeout,
            application,
            quic,
            handshake_timeout_override,
            resource_budgets,
            listener_budget,
        )
    }

    /// Prepares a QUIC DNS listener configuration with explicit resource and listener budgets.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if the server TLS or QUIC crypto configuration is invalid.
    #[allow(
        clippy::too_many_arguments,
        reason = "public QUIC DNS configuration entry point accepts explicit TLS, policy, QUIC, and budget arguments"
    )]
    pub fn prepare_with_quic_and_budgets(
        tls: &RawTlsServerPlan,
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        application: QuicDnsApplication,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        handshake_timeout_override: Option<Duration>,
        resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
        listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    ) -> Result<Self, RawTlsConfigError> {
        let rustls = crate::raw_tls_config::prepared_server_with_admission(tls)?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls.current_config())
            .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        let max_streams = policy.max_active_sessions().min(64);
        let doq = matches!(&application, QuicDnsApplication::Doq);
        let quic_limits = resource_budgets
            .as_ref()
            .map_or_else(weneed_config_adapter::GeneralQuicLimits::default, |budgets| {
                budgets.quic_limits()
            });
        let (def_stream, def_conn, def_send) = if doq {
            (
                weneed_config_adapter::DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW,
                weneed_config_adapter::DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW,
                weneed_config_adapter::DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
            )
        } else {
            (
                weneed_config_adapter::DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
                weneed_config_adapter::DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW,
                weneed_config_adapter::DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW,
            )
        };
        let resolved = weneed_config_adapter::NativeQuicWindowPlan::default().resolve_windows(
            def_stream,
            def_stream,
            def_conn,
            def_conn,
            def_send,
            quic_limits,
        );
        let memory_cost =
            crate::quic_shared::QuicMemoryBudget::connection_cost(resolved.max_conn, resolved.send);
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(
                u32::try_from(max_streams).unwrap_or(64),
            ))
            // A single slot lets the service classify a received illegal stream
            // with the DoQ application error.
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(if doq { 1 } else { 32 }))
            .stream_receive_window(crate::vless_quic::clamp_quic_varint(resolved.init_stream))
            .max_stream_receive_window(crate::vless_quic::clamp_quic_varint(resolved.max_stream))
            .receive_window(crate::vless_quic::clamp_quic_varint(resolved.init_conn))
            .max_receive_window(crate::vless_quic::clamp_quic_varint(resolved.max_conn))
            .send_window(resolved.send)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .enable_segmentation_offload(quic.gso);
        let base_transport = Arc::new(transport);
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server
            .transport_config(Arc::clone(&base_transport))
            .migration(true)
            .validate_migrated_peer_address(true)
            .max_incoming(policy.max_pending_handshakes());
        let limits = Arc::new(Limits {
            parents: Arc::new(Semaphore::new(policy.max_active_sessions().min(128))),
            handshakes: Arc::new(Semaphore::new(policy.max_pending_handshakes())),
            handshake_timeout: handshake_timeout_override
                .unwrap_or_else(|| policy.session().establishment_timeout()),
            query_timeout,
            max_streams,
            max_pending_handshakes: policy.max_pending_handshakes(),
            tls: rustls,
            base_transport,
            acl: None,
            resource_budgets,
            listener_budget,
            memory_cost,
            ech_cache: None,
        });
        Ok(Self {
            server,
            shutdown_timeout: policy.shutdown_timeout(),
            limits,
            application,
            quic,
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn memory_cost(&self) -> u64 {
        self.limits.memory_cost
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn base_transport(&self) -> &quinn::TransportConfig {
        &self.limits.base_transport
    }

    /// Binds a new UDP socket on `address` and starts a QUIC DNS listener.
    ///
    /// # Errors
    /// Returns an I/O error if binding the UDP socket or creating the QUIC endpoint fails.
    pub fn bind(
        &self,
        address: SocketAddr,
        acl: Option<Arc<InboundAccessControl>>,
    ) -> io::Result<QuicDnsListener> {
        let socket = UdpSocket::bind(address)?;
        socket.set_nonblocking(true)?;
        self.bind_socket(socket, acl)
    }

    /// Attaches a QUIC DNS listener to an existing UDP socket.
    ///
    /// # Errors
    /// Returns an I/O error if configuring non-blocking mode or creating the QUIC endpoint fails.
    pub fn bind_socket(
        &self,
        socket: UdpSocket,
        acl: Option<Arc<InboundAccessControl>>,
    ) -> io::Result<QuicDnsListener> {
        socket.set_nonblocking(true)?;
        let mut server = self.server.clone();
        let listener_acl = acl.clone();
        let per_ip = self
            .limits
            .resource_budgets
            .as_ref()
            .map(|budgets| Arc::clone(&budgets.per_ip));
        if listener_acl.is_some() || per_ip.is_some() {
            server.peer_address_policy(move |peer| {
                listener_acl.as_ref().is_none_or(|control| control.allows(peer.ip()))
                    && per_ip
                        .as_ref()
                        .is_none_or(|budget| budget.has_room(peer.ip()))
            });
        }
        let has_ech = server_config_has_ech(&self.limits.tls.current_config());
        let ech_cache = has_ech.then(|| Arc::new(QuicEchHelloCache::new()));
        let limits = Arc::new(Limits {
            parents: Arc::clone(&self.limits.parents),
            handshakes: Arc::clone(&self.limits.handshakes),
            handshake_timeout: self.limits.handshake_timeout,
            query_timeout: self.limits.query_timeout,
            max_streams: self.limits.max_streams,
            max_pending_handshakes: self.limits.max_pending_handshakes,
            tls: self.limits.tls.clone(),
            base_transport: Arc::clone(&self.limits.base_transport),
            acl,
            resource_budgets: self.limits.resource_budgets.clone(),
            listener_budget: self.limits.listener_budget.clone(),
            memory_cost: self.limits.memory_cost,
            ech_cache: ech_cache.clone(),
        });
        let drivers = crate::vless_quic::ListenerDrivers::new();
        let endpoint = if let Some(cache) = ech_cache {
            let base_sock = if !self.quic.gso || !self.quic.ecn {
                crate::vless_quic::socket::wrap_std_udp_socket(socket, self.quic)?
            } else {
                quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?
            };
            let peek_sock = QuicEchPeekUdpSocket::wrap(base_sock, cache);
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server),
                peek_sock,
                drivers.runtime(),
            )?
        } else if !self.quic.gso || !self.quic.ecn {
            let wrapped = crate::vless_quic::socket::wrap_std_udp_socket(socket, self.quic)?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server),
                wrapped,
                drivers.runtime(),
            )?
        } else {
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server),
                socket,
                drivers.runtime(),
            )?
        };
        Ok(QuicDnsListener {
            endpoint,
            drivers,
            shutdown_timeout: self.shutdown_timeout,
            limits,
            application: self.application.clone(),
        })
    }
}

pub struct QuicDnsListener {
    endpoint: quinn::Endpoint,
    drivers: crate::vless_quic::ListenerDrivers,
    shutdown_timeout: Duration,
    limits: Arc<Limits>,
    application: QuicDnsApplication,
}

impl QuicDnsListener {
    /// Returns the local UDP socket address bound by this listener.
    ///
    /// # Errors
    /// Returns an I/O error if querying the underlying endpoint address fails.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Runs the QUIC DNS accept loop until `stop` is cancelled or a fatal worker error occurs.
    ///
    /// # Errors
    /// Returns an I/O error if resolving the local address fails, the endpoint stops accepting,
    /// or a spawned connection task panics.
    pub async fn run(self, service: TunDns, stop: &CancellationToken) -> io::Result<()> {
        let local_port = self.local_addr()?.port();
        let mut parents = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break Ok(()),
                joined = parents.join_next(), if !parents.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        break Err(io::Error::other("DNS QUIC connection worker panicked"));
                    }
                }
                arrived = self.endpoint.accept() => {
                    let Some(arrived) = arrived else {
                        break Err(io::Error::other("DNS QUIC endpoint stopped accepting"));
                    };
                    let limits = Arc::clone(&self.limits);
                    let (Ok(active), Ok(handshake)) = (
                        Arc::clone(&limits.parents).try_acquire_owned(),
                        Arc::clone(&limits.handshakes).try_acquire_owned(),
                    ) else {
                        arrived.refuse();
                        continue;
                    };
                    let ctx = IncomingQuicDnsContext {
                        limits,
                        #[cfg(feature = "transport-xhttp-h3")]
                        application: self.application.clone(),
                        service: service.clone(),
                        local_port,
                        stop: stop.clone(),
                    };
                    parents.spawn(serve_incoming_quic_dns(arrived, active, handshake, ctx));
                }
            }
        };
        let normal = match &self.application {
            QuicDnsApplication::Doq => 0_u32,
            #[cfg(feature = "transport-xhttp-h3")]
            QuicDnsApplication::Doh3(_) => 0x100,
        };
        // Keep a tail for the outer listener join; parent shutdown and
        // endpoint retirement consume the same absolute budget.
        let permit = self.shutdown_timeout.min(Duration::from_secs(10));
        let tail = (permit / 4).min(Duration::from_millis(50));
        let deadline = std::time::Instant::now() + permit.saturating_sub(tail);
        self.endpoint.close(normal.into(), b"DNS listener shutdown");
        parents.shutdown().await;
        result.and(self.drivers.finish(self.endpoint, deadline).await)
    }
}

struct IncomingQuicDnsContext {
    limits: Arc<Limits>,
    #[cfg(feature = "transport-xhttp-h3")]
    application: QuicDnsApplication,
    service: TunDns,
    local_port: u16,
    stop: CancellationToken,
}

fn build_per_conn_quic_dns_config(
    arrived: &quinn::Incoming,
    limits: &Limits,
    raw_hello: Option<&[u8]>,
) -> Option<quinn::ServerConfig> {
    let remote_address = arrived.remote_address();
    let peer_ip = remote_address.ip().to_canonical();
    let local_ip = arrived.local_ip().map(|ip| ip.to_canonical());
    let base_tls = limits.tls.current_config();
    let active_tls = crate::raw_tls_config::refresh_server_config_ech_for_hello(&base_tls, raw_hello);
    let mut per_conn_tls = (*active_tls).clone();
    per_conn_tls.cert_resolver = Arc::new(crate::raw_tls_config::ScopedAddrCertResolver {
        inner: Arc::clone(&active_tls.cert_resolver),
        peer_ip: Some(peer_ip),
        local_ip,
    });
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(per_conn_tls).ok()?;
    let mut per_conn_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    per_conn_cfg
        .transport_config(Arc::clone(&limits.base_transport))
        .migration(true)
        .validate_migrated_peer_address(true)
        .max_incoming(limits.max_pending_handshakes);
    let acl_policy = limits.acl.clone();
    let per_ip_budget = limits
        .resource_budgets
        .as_ref()
        .map(|budgets| Arc::clone(&budgets.per_ip));
    if acl_policy.is_some() || per_ip_budget.is_some() {
        per_conn_cfg.peer_address_policy(move |peer| {
            acl_policy
                .as_ref()
                .is_none_or(|control| control.allows(peer.ip()))
                && per_ip_budget
                    .as_ref()
                    .is_none_or(|budget| budget.has_room(peer.ip()))
        });
    }
    Some(per_conn_cfg)
}

async fn serve_incoming_quic_dns(
    arrived: quinn::Incoming,
    active: tokio::sync::OwnedSemaphorePermit,
    handshake: tokio::sync::OwnedSemaphorePermit,
    ctx: IncomingQuicDnsContext,
) {
    let _active = active;
    #[cfg(feature = "transport-xhttp-h3")]
    let remote_address = arrived.remote_address();
    let raw_hello = match &ctx.limits.ech_cache {
        Some(cache) => cache.take_or_wait(arrived.orig_dst_cid().as_ref()).await,
        None => None,
    };
    let Some(per_conn_cfg) =
        build_per_conn_quic_dns_config(&arrived, &ctx.limits, raw_hello.as_deref())
    else {
        return;
    };
    let Ok(connecting) = arrived.accept_with(Arc::new(per_conn_cfg)) else {
        return;
    };
    #[cfg(feature = "transport-xhttp-h3")]
    if let QuicDnsApplication::Doh3(plan) = ctx.application {
        serve_h3(
            connecting,
            remote_address,
            handshake,
            Doh3ServeContext {
                limits: ctx.limits,
                plan,
                service: ctx.service,
                port: ctx.local_port,
                stop: ctx.stop,
            },
        )
        .await;
        return;
    }
    let connected = tokio::select! {
        biased;
        () = ctx.stop.cancelled() => return,
        result = tokio::time::timeout(ctx.limits.handshake_timeout, connecting) => result,
    };
    let Ok(Ok(connection)) = connected else { return };
    drop(handshake);
    let memory_guard = match &ctx.limits.resource_budgets {
        Some(budgets) => {
            let Some(guard) = budgets.quic_memory.try_reserve(ctx.limits.memory_cost) else {
                connection.close(CANCELLED.into(), b"quic memory limit");
                return;
            };
            Some(guard)
        }
        None => None,
    };
    let session_permit = match (&ctx.limits.resource_budgets, &ctx.limits.listener_budget) {
        (Some(budgets), Some(listener_budget)) => {
            let Some(permit) = budgets
                .admit_outer_inbound(listener_budget, Some(connection.remote_address().ip()))
            else {
                connection.close(CANCELLED.into(), b"connection limit");
                return;
            };
            Some(permit)
        }
        _ => None,
    };
    if connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_none_or(|data| data.protocol.as_deref() != Some(b"doq"))
    {
        connection.close(PROTOCOL_ERROR.into(), b"doq ALPN required");
        return;
    }
    let Ok(certificate) = ctx.limits.client_admission(&connection) else {
        connection.close(CANCELLED.into(), b"client certificate admission failed");
        return;
    };
    DoqConnection {
        connection,
        service: ctx.service,
        local_port: ctx.local_port,
        stop: ctx.stop,
        limits: ctx.limits,
        dangling: AtomicUsize::new(0),
        certificate,
        _memory_guard: memory_guard,
        session_permit: Mutex::new(session_permit),
    }
    .run()
    .await;
}

#[cfg(feature = "transport-xhttp-h3")]
struct Doh3ServeContext {
    limits: Arc<Limits>,
    plan: Arc<weneed_config_adapter::NativeDohInboundPlan>,
    service: TunDns,
    port: u16,
    stop: CancellationToken,
}

#[cfg(feature = "transport-xhttp-h3")]
enum Doh3RecvOutcome<R> {
    Request(R),
    MtlsInvalidated(crate::tls_client_auth::ClientAuthStatus),
    Stop,
}

#[cfg(feature = "transport-xhttp-h3")]
struct AdmittedH3Parent {
    parent: weneed_h3_transport::server::H3ServerConnection,
    _memory_guard: Option<crate::quic_shared::QuicMemoryGuard>,
    session_permit: Option<crate::connection_budget::InboundSessionPermit>,
    certificate: ClientCertificateAdmission,
}

#[cfg(feature = "transport-xhttp-h3")]
async fn admit_h3_parent(
    connecting: quinn::Connecting,
    remote_address: SocketAddr,
    handshake: tokio::sync::OwnedSemaphorePermit,
    limits: &Limits,
    counts: &Arc<weneed_h3_transport::task_runtime::LiveCounts>,
    stop: &CancellationToken,
) -> Option<AdmittedH3Parent> {
    use crate::doh_inbound::HEADER_LIMIT;
    use weneed_h3_transport::server::H3ServerConnection;

    let admitted = tokio::select! {
        biased;
        () = stop.cancelled() => return None,
        result = H3ServerConnection::accept_connecting_with_limits(
            connecting,
            remote_address,
            counts,
            Some(HEADER_LIMIT as u64),
            Some(limits.handshake_timeout),
            |_| {},
        ) => result,
    };
    let parent = admitted.ok()?;
    drop(handshake);
    let memory_guard = match &limits.resource_budgets {
        Some(budgets) => {
            let Some(guard) = budgets.quic_memory.try_reserve(limits.memory_cost) else {
                parent.close_abrupt(0x10c, b"quic memory limit");
                return None;
            };
            Some(guard)
        }
        None => None,
    };
    let session_permit = match (&limits.resource_budgets, &limits.listener_budget) {
        (Some(budgets), Some(listener_budget)) => {
            let Some(permit) = budgets.admit_outer_inbound(
                listener_budget,
                Some(parent.quic_handle().remote_address().ip()),
            ) else {
                parent.close_abrupt(0x10c, b"connection limit");
                return None;
            };
            Some(permit)
        }
        _ => None,
    };
    let Ok(certificate) = limits.client_admission(&parent.quic_handle()) else {
        parent.close_abrupt(0x10c, b"client certificate admission failed");
        return None;
    };
    Some(AdmittedH3Parent {
        parent,
        _memory_guard: memory_guard,
        session_permit,
        certificate,
    })
}

#[cfg(feature = "transport-xhttp-h3")]
async fn begin_h3_mtls_drain(
    parent: &mut weneed_h3_transport::server::H3ServerConnection,
    revoked: bool,
    streams_empty: bool,
    mtls_drain_timer: std::pin::Pin<&mut tokio::time::Sleep>,
    mtls_drain_cap: Duration,
) -> bool {
    let _ = parent.send_goaway().await;
    if revoked {
        parent.close_abrupt(0x10c, b"client certificate revoked");
        return true;
    }
    if streams_empty {
        return true;
    }
    mtls_drain_timer.reset(Instant::now() + mtls_drain_cap);
    false
}

#[cfg(feature = "transport-xhttp-h3")]
async fn reject_draining_h3_request(
    parent: &mut weneed_h3_transport::server::H3ServerConnection,
    request: weneed_h3_transport::server::H3Request,
    certificate: &ClientCertificateAdmission,
    streams_empty: bool,
    mtls_draining: &mut bool,
    mtls_drain_timer: std::pin::Pin<&mut tokio::time::Sleep>,
    mtls_drain_cap: Duration,
) -> bool {
    if let Ok(resp) = http::Response::builder()
        .status(http::StatusCode::FORBIDDEN)
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(())
    {
        let _ = request.respond(resp, bytes::Bytes::new()).await;
    }
    if !*mtls_draining {
        *mtls_draining = true;
        return begin_h3_mtls_drain(
            parent,
            certificate.is_explicitly_revoked(),
            streams_empty,
            mtls_drain_timer,
            mtls_drain_cap,
        )
        .await;
    }
    false
}

#[cfg(feature = "transport-xhttp-h3")]
struct H3MtlsWaitState<'a, F> {
    monitoring: bool,
    draining: &'a mut bool,
    timer: std::pin::Pin<&'a mut tokio::time::Sleep>,
    cap: Duration,
    wait: std::pin::Pin<&'a mut F>,
}

#[cfg(feature = "transport-xhttp-h3")]
async fn wait_for_h3_stream_slot<F>(
    parent: &mut weneed_h3_transport::server::H3ServerConnection,
    streams: &mut JoinSet<()>,
    stop: &CancellationToken,
    mut mtls: H3MtlsWaitState<'_, F>,
) -> bool
where
    F: std::future::Future<Output = crate::tls_client_auth::ClientAuthStatus>,
{
    tokio::select! {
        biased;
        () = stop.cancelled() => true,
        () = &mut mtls.timer, if *mtls.draining => true,
        mtls_status = &mut mtls.wait, if mtls.monitoring && !*mtls.draining => {
            *mtls.draining = true;
            let revoked = matches!(
                mtls_status,
                crate::tls_client_auth::ClientAuthStatus::GenerationRotated {
                    still_verified: false
                }
            );
            begin_h3_mtls_drain(parent, revoked, false, mtls.timer, mtls.cap).await
        }
        _ = streams.join_next() => *mtls.draining && streams.is_empty(),
    }
}

#[cfg(feature = "transport-xhttp-h3")]
async fn recv_next_h3_outcome<F>(
    parent: &mut weneed_h3_transport::server::H3ServerConnection,
    counts: &Arc<weneed_h3_transport::task_runtime::LiveCounts>,
    streams: &mut JoinSet<()>,
    stop: &CancellationToken,
    mut mtls: H3MtlsWaitState<'_, F>,
) -> Doh3RecvOutcome<
    Result<weneed_h3_transport::server::H3Request, weneed_h3_transport::error::H3Error>,
>
where
    F: std::future::Future<Output = crate::tls_client_auth::ClientAuthStatus>,
{
    let receive = parent.recv_request(counts);
    tokio::pin!(receive);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break Doh3RecvOutcome::Stop,
            () = &mut mtls.timer, if *mtls.draining => break Doh3RecvOutcome::Stop,
            mtls_status = &mut mtls.wait, if mtls.monitoring && !*mtls.draining => {
                break Doh3RecvOutcome::MtlsInvalidated(mtls_status);
            }
            result = &mut receive => break Doh3RecvOutcome::Request(result),
            _ = streams.join_next(), if !streams.is_empty() => {
                if *mtls.draining && streams.is_empty() {
                    break Doh3RecvOutcome::Stop;
                }
            }
        }
    }
}

#[cfg(feature = "transport-xhttp-h3")]
fn spawn_h3_request_task(
    streams: &mut JoinSet<()>,
    ctx: &Doh3ServeContext,
    certificate: &ClientCertificateAdmission,
    peer: SocketAddr,
    request: weneed_h3_transport::server::H3Request,
) {
    let connection = crate::doh_inbound::DohConnection {
        service: ctx.service.clone(),
        plan: Arc::clone(&ctx.plan),
        peer,
        provenance: crate::proxy_protocol::ClientProvenance::Direct(peer),
        port: ctx.port,
        network: Network::Udp,
        request_timeout: ctx.limits.query_timeout,
        stop: ctx.stop.clone(),
        certificate: certificate.clone(),
        #[cfg(unix)]
        unix_live_acl: None,
    };
    streams.spawn(async move {
        connection.h3_exchange(request).await;
    });
}

#[cfg(feature = "transport-xhttp-h3")]
async fn begin_h3_mtls_status_drain(
    parent: &mut weneed_h3_transport::server::H3ServerConnection,
    mtls_status: crate::tls_client_auth::ClientAuthStatus,
    streams_empty: bool,
    mtls_draining: &mut bool,
    mtls_drain_timer: std::pin::Pin<&mut tokio::time::Sleep>,
    mtls_drain_cap: Duration,
) -> bool {
    *mtls_draining = true;
    let revoked = matches!(
        mtls_status,
        crate::tls_client_auth::ClientAuthStatus::GenerationRotated {
            still_verified: false
        }
    );
    begin_h3_mtls_drain(parent, revoked, streams_empty, mtls_drain_timer, mtls_drain_cap).await
}

#[cfg(feature = "transport-xhttp-h3")]
async fn wait_h3_mtls_invalidation(
    certificate: ClientCertificateAdmission,
) -> crate::tls_client_auth::ClientAuthStatus {
    if certificate.needs_monitoring() {
        certificate.wait_invalidated().await
    } else {
        std::future::pending::<crate::tls_client_auth::ClientAuthStatus>().await
    }
}

#[cfg(feature = "transport-xhttp-h3")]
async fn serve_h3(
    connecting: quinn::Connecting,
    remote_address: SocketAddr,
    handshake: tokio::sync::OwnedSemaphorePermit,
    ctx: Doh3ServeContext,
) {
    use weneed_h3_transport::{error::H3Error, task_runtime::LiveCounts};

    let counts = Arc::new(LiveCounts::default());
    let Some(AdmittedH3Parent {
        mut parent,
        _memory_guard,
        mut session_permit,
        certificate,
    }) = admit_h3_parent(connecting, remote_address, handshake, &ctx.limits, &counts, &ctx.stop)
        .await
    else {
        return;
    };
    let mut streams = JoinSet::new();
    let mtls_monitoring = certificate.needs_monitoring();
    let mut mtls_draining = false;
    let mtls_drain_cap =
        crate::tls_client_auth::mtls_drain_timeout(Some(ctx.limits.query_timeout));
    let mtls_drain_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(mtls_drain_timer);
    let mtls_wait = wait_h3_mtls_invalidation(certificate.clone());
    tokio::pin!(mtls_wait);
    loop {
        if streams.len() >= ctx.limits.max_streams {
            let mtls = H3MtlsWaitState {
                monitoring: mtls_monitoring,
                draining: &mut mtls_draining,
                timer: mtls_drain_timer.as_mut(),
                cap: mtls_drain_cap,
                wait: mtls_wait.as_mut(),
            };
            if wait_for_h3_stream_slot(&mut parent, &mut streams, &ctx.stop, mtls).await {
                break;
            }
        }
        let mtls = H3MtlsWaitState {
            monitoring: mtls_monitoring,
            draining: &mut mtls_draining,
            timer: mtls_drain_timer.as_mut(),
            cap: mtls_drain_cap,
            wait: mtls_wait.as_mut(),
        };
        let outcome =
            recv_next_h3_outcome(&mut parent, &counts, &mut streams, &ctx.stop, mtls).await;
        let request = match outcome {
            Doh3RecvOutcome::MtlsInvalidated(mtls_status) => {
                if begin_h3_mtls_status_drain(
                    &mut parent,
                    mtls_status,
                    streams.is_empty(),
                    &mut mtls_draining,
                    mtls_drain_timer.as_mut(),
                    mtls_drain_cap,
                )
                .await
                {
                    break;
                }
                continue;
            }
            Doh3RecvOutcome::Request(Ok(request)) => request,
            Doh3RecvOutcome::Request(Err(H3Error::Timeout(_) | H3Error::H3Stream(_))) => continue,
            Doh3RecvOutcome::Stop | Doh3RecvOutcome::Request(Err(_)) => break,
        };
        if mtls_draining || !certificate.allows_request() {
            if reject_draining_h3_request(
                &mut parent,
                request,
                &certificate,
                streams.is_empty(),
                &mut mtls_draining,
                mtls_drain_timer.as_mut(),
                mtls_drain_cap,
            )
            .await
            {
                break;
            }
            continue;
        }
        let live_peer = parent.quic_handle().remote_address();
        let peer_ip = live_peer.ip().to_canonical();
        if ctx.limits.acl.as_ref().is_some_and(|acl| !acl.allows(peer_ip)) {
            parent.close_abrupt(0x10c, b"acl blocked migrated path");
            break;
        }
        if let Some(permit) = session_permit.as_mut()
            && !permit.try_migrate_ip(peer_ip)
        {
            parent.close_abrupt(0x10c, b"per-ip limit");
            break;
        }
        let peer = SocketAddr::new(peer_ip, live_peer.port());
        spawn_h3_request_task(&mut streams, &ctx, &certificate, peer, request);
    }
    streams.shutdown().await;
    if mtls_draining && !certificate.is_explicitly_revoked() {
        let _ = parent.shutdown().await;
    }
}

struct DoqConnection {
    connection: Connection,
    service: TunDns,
    local_port: u16,
    stop: CancellationToken,
    limits: Arc<Limits>,
    dangling: AtomicUsize,
    certificate: ClientCertificateAdmission,
    _memory_guard: Option<crate::quic_shared::QuicMemoryGuard>,
    session_permit: Mutex<Option<crate::connection_budget::InboundSessionPermit>>,
}

impl DoqConnection {
    async fn run(self) {
        let this = Arc::new(self);
        let mut streams = JoinSet::new();
        let mtls_monitoring = this.certificate.needs_monitoring();
        let mtls_wait_cert = this.certificate.clone();
        let mtls_wait = async move {
            if mtls_wait_cert.needs_monitoring() {
                mtls_wait_cert.wait_invalidated().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(mtls_wait);
        loop {
            tokio::select! {
                biased;
                () = this.stop.cancelled() => break,
                () = &mut mtls_wait, if mtls_monitoring => {
                    this.connection.close(CANCELLED.into(), b"client certificate invalidated");
                    break;
                }
                _ = this.connection.closed() => break,
                unidirectional = this.connection.accept_uni() => {
                    if unidirectional.is_ok() {
                        this.connection.close(PROTOCOL_ERROR.into(), b"unexpected unidirectional stream");
                    }
                    break;
                }
                joined = streams.join_next(), if !streams.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        this.connection.close(1_u32.into(), b"request worker failed");
                        break;
                    }
                }
                accepted = this.connection.accept_bi(), if streams.len() < this.limits.max_streams => {
                    let Ok((send, recv)) = accepted else { break };
                    let peer_ip = this.connection.remote_address().ip().to_canonical();
                    if this.limits.acl.as_ref().is_some_and(|acl| !acl.allows(peer_ip)) {
                        this.connection
                            .close(CANCELLED.into(), b"acl blocked migrated path");
                        break;
                    }
                    let migrated_ok = {
                        let mut guard = this
                            .session_permit
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard
                            .as_mut()
                            .is_none_or(|permit| permit.try_migrate_ip(peer_ip))
                    };
                    if !migrated_ok {
                        this.connection.close(CANCELLED.into(), b"per-ip limit");
                        break;
                    }
                    let connection = Arc::clone(&this);
                    streams.spawn(async move { connection.exchange(send, recv).await; });
                }
            }
        }
        streams.shutdown().await;
    }

    async fn try_reply_loop_servfail(
        &self,
        send: &mut SendStream,
        request: &[u8],
        peer: SocketAddr,
        deadline: Instant,
    ) -> bool {
        let target_dst = SocketAddr::new(
            self.connection.local_ip().map_or(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                |ip| ip.to_canonical(),
            ),
            self.local_port,
        );
        if let Some(qname) = crate::config_driven_dns::loop_guard::extract_dns_wire_qname(request)
            && crate::config_driven_dns::loop_guard::any_active_inbound_loop(
                &qname, true, peer, target_dst,
            )
            && let Some(servfail) =
                crate::config_driven_dns::loop_guard::build_dns_servfail_reply(request)
            && let Ok(length) = u16::try_from(servfail.len())
        {
            let mut frame = Vec::with_capacity(servfail.len() + 2);
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&servfail);
            let _ = tokio::time::timeout_at(deadline, async {
                let _ = send.write_all(&frame).await;
                let _ = send.finish();
            })
            .await;
            return true;
        }
        false
    }

    async fn exchange(&self, mut send: SendStream, mut recv: RecvStream) {
        let Some(deadline) = Instant::now().checked_add(self.limits.query_timeout) else {
            close_stream(&mut send, &mut recv, CANCELLED);
            return;
        };
        let received = tokio::select! {
            biased;
            result = read_query(&mut recv, deadline) => result,
            () = self.stop.cancelled() => Err(FrameError::Cancelled),
            _ = send.stopped() => Err(FrameError::Cancelled),
        };
        let request = match received {
            Ok(message) => {
                self.dangling.store(0, Ordering::Relaxed);
                message
            }
            Err(FrameError::Protocol(reason)) => {
                self.connection.close(PROTOCOL_ERROR.into(), reason);
                return;
            }
            Err(FrameError::FinOverdue) => {
                if self.dangling.fetch_add(1, Ordering::Relaxed) + 1 >= DANGLING_STREAM_LIMIT {
                    self.connection
                        .close(PROTOCOL_ERROR.into(), b"too many streams without FIN");
                } else {
                    close_stream(&mut send, &mut recv, PROTOCOL_ERROR);
                }
                return;
            }
            Err(FrameError::Cancelled) => {
                close_stream(&mut send, &mut recv, CANCELLED);
                return;
            }
        };
        if !self.certificate.allows_request() {
            close_stream(&mut send, &mut recv, CANCELLED);
            return;
        }

        // Quinn publishes a changed peer only after validating and admitting
        // the new path. Capture that peer when the complete query is admitted.
        let peer = self.connection.remote_address();
        if self
            .try_reply_loop_servfail(&mut send, &request, peer, deadline)
            .await
        {
            return;
        }
        let stopped = send.stopped();
        let work = async {
            let Some(reply) = self
                .service
                .answer_stream_message(
                    Some(peer),
                    self.local_port,
                    Network::Udp,
                    &request,
                    &self.stop,
                )
                .await
            else {
                return false;
            };
            let Ok(length) = u16::try_from(reply.bytes.len()) else {
                return false;
            };
            let mut frame = Vec::with_capacity(reply.bytes.len() + 2);
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&reply.bytes);
            if self
                .service
                .write_response(&mut send, reply.scope, &frame)
                .await
                .is_err()
            {
                return false;
            }
            self.service
                .publish_response(reply.scope, || send.finish())
                .is_some_and(|result| result.is_ok())
        };
        let written = tokio::select! {
            biased;
            () = self.stop.cancelled() => false,
            _ = stopped => false,
            result = tokio::time::timeout_at(deadline, work) => result.unwrap_or(false),
        };
        if !written {
            close_stream(&mut send, &mut recv, CANCELLED);
        }
    }
}

fn close_stream(send: &mut SendStream, recv: &mut RecvStream, code: u32) {
    let _ = send.reset(code.into());
    let _ = recv.stop(code.into());
}

enum FrameError {
    Cancelled,
    Protocol(&'static [u8]),
    FinOverdue,
}

async fn read_query(recv: &mut RecvStream, deadline: Instant) -> Result<Vec<u8>, FrameError> {
    let read = async {
        let mut prefix = [0; 2];
        recv.read_exact(&mut prefix)
            .await
            .map_err(|err| read_error(&err))?;
        let size = usize::from(u16::from_be_bytes(prefix));
        if size < 12 {
            return Err(FrameError::Protocol(b"short DNS request"));
        }
        let mut wire = vec![0; size];
        recv.read_exact(&mut wire)
            .await
            .map_err(|err| read_error(&err))?;
        if !wire.starts_with(&[0, 0]) {
            return Err(FrameError::Protocol(b"nonzero DNS request ID"));
        }
        if has_doq_keepalive(&wire) {
            return Err(FrameError::Protocol(b"forbidden EDNS TCP keepalive"));
        }
        Ok(wire)
    };
    let query = tokio::time::timeout_at(deadline, read)
        .await
        .map_err(|_| FrameError::Cancelled)??;
    let grace = Instant::now() + FIN_GRACE;
    let mut extra = [0];
    match tokio::time::timeout_at(deadline.min(grace), recv.read(&mut extra)).await {
        Ok(Ok(None)) => Ok(query),
        Ok(Ok(Some(_))) => Err(FrameError::Protocol(b"bytes after DNS request")),
        Ok(Err(_)) => Err(FrameError::Cancelled),
        Err(_) if deadline <= grace => Err(FrameError::Cancelled),
        Err(_) => Err(FrameError::FinOverdue),
    }
}

fn read_error(error: &ReadExactError) -> FrameError {
    match error {
        ReadExactError::FinishedEarly(_) => {
            FrameError::Protocol(b"FIN before complete DNS request")
        }
        ReadExactError::ReadError(_) => FrameError::Cancelled,
    }
}

#[cfg(test)]
mod quic_dns_edge_tests {
    use super::*;
    use base64ct::{Base64, Encoding};
    use rustls::crypto::aws_lc_rs::hpke::{ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128};
    use rustls::crypto::hpke::Hpke;

    const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

    fn pem_wrap(label: &str, der: &[u8]) -> String {
        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-----END {label}-----\n"));
        out
    }

    fn gen_ech_key_rfc9934(config_id: u8, public_name: &str) -> (Vec<u8>, String) {
        let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (pk, sk) = suite.generate_key_pair().unwrap();
        let config_list = rustls::server::ServerEchConfig::encode_v18_config_list(
            config_id,
            suite,
            pk.0.as_ref(),
            32,
            public_name,
        )
        .unwrap();
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(sk.secret_bytes());
        let pem = format!(
            "{}{}",
            pem_wrap("PRIVATE KEY", &pkcs8),
            pem_wrap("ECHCONFIG", &config_list)
        );
        (config_list, pem)
    }

    fn build_encrypted_quic_v1_initial(dcid: &[u8], pn: u8, crypto_offset: usize, crypto_data: &[u8]) -> Vec<u8> {
        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO frame
        // Encode offset & length as 2-byte QUIC varints (valid up to 16383).
        let off_v = 0x4000_u16 | u16::try_from(crypto_offset).unwrap();
        let len_v = 0x4000_u16 | u16::try_from(crypto_data.len()).unwrap();
        plaintext.extend_from_slice(&off_v.to_be_bytes());
        plaintext.extend_from_slice(&len_v.to_be_bytes());
        plaintext.extend_from_slice(crypto_data);
        // Pad so ciphertext + tag >= 20 bytes for 16-byte header protection sample at pn_offset+4.
        while plaintext.len() < 32 {
            plaintext.push(0x00);
        }

        let (key, iv, hp_key) = derive_ech_quic_initial_keys(ECH_QUIC_V1, dcid).unwrap();
        let payload_len = 1 + plaintext.len() + 16; // 1-byte PN + plaintext + 16-byte GCM tag
        let plen_v = 0x4000_u16 | u16::try_from(payload_len).unwrap();

        let mut header = Vec::new();
        header.push(0xc0); // Long header, Initial (0x00), 1-byte PN (0x00)
        header.extend_from_slice(&ECH_QUIC_V1.to_be_bytes());
        header.push(u8::try_from(dcid.len()).unwrap());
        header.extend_from_slice(dcid);
        header.push(0); // scid_len = 0
        header.push(0); // token_len = 0
        header.extend_from_slice(&plen_v.to_be_bytes());
        let pn_offset = header.len();
        header.push(pn);

        let mut nonce = iv;
        nonce[11] ^= pn;
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
        let mut encrypted = plaintext;
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header.as_slice()),
            &mut encrypted,
        )
        .unwrap();

        let mut pkt = header;
        pkt.extend_from_slice(&encrypted);
        let sample: [u8; 16] = pkt[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let mask = AesEcbBlockCipher::new(&hp_key).unwrap().encrypt_block(sample);
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "End-to-end QUIC Initial split reassembly and multi-key ECH DoQ handshake test"
    )]
    async fn b06_quic_ech_cache_reassembles_split_initial_and_doq_selects_secondary_ech_key() {
        // 1. Unit test: split 2-packet QUIC v1 Initial CRYPTO reassembly + garbage rejection.
        let cache = Arc::new(QuicEchHelloCache::new());
        cache.observe_datagram(b"not-a-quic-packet");
        assert!(cache.take_or_wait(b"missing").await.is_none());

        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let mut fake_ch = vec![1u8, 0, 0, 12];
        fake_ch.extend_from_slice(&[0xaa; 12]);
        let pkt1 = build_encrypted_quic_v1_initial(dcid, 0, 0, &fake_ch[..8]);
        let pkt2 = build_encrypted_quic_v1_initial(dcid, 1, 8, &fake_ch[8..]);
        cache.observe_datagram(&pkt1);
        let cache_c = Arc::clone(&cache);
        let waiter = tokio::spawn(async move { cache_c.take_or_wait(dcid).await });
        tokio::time::sleep(Duration::from_millis(5)).await;
        cache.observe_datagram(&pkt2);
        let records = waiter
            .await
            .unwrap()
            .expect("split 2-packet QUIC Initial ClientHello must reassemble");
        assert_eq!(&records[..5], &[22, 0x03, 0x01, 0, 16]);
        assert_eq!(&records[5..], fake_ch.as_slice());

        // 2. End-to-end DoQ multi-key ECH handshake: server has [Key 11 (primary), Key 22 (secondary)],
        //    client encrypts with Key 22 (secondary) -> MUST complete with ECH accepted!
        let mut params = rcgen::CertificateParams::new(vec![
            "outer.doq.test".to_owned(),
            "inner.doq.test".to_owned(),
        ])
        .unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let (_cfg_primary, pem_primary) = gen_ech_key_rfc9934(11, "outer.doq.test");
        let (cfg_secondary, pem_secondary) = gen_ech_key_rfc9934(22, "outer.doq.test");
        let (cfg_unknown, _) = gen_ech_key_rfc9934(99, "outer.doq.test");
        let multi_pem = format!("{pem_primary}{pem_secondary}");

        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "doq-b06",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18853},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["doq"],
                        "certificates": [{
                            "cert": pem_wrap("CERTIFICATE", cert.der().as_ref()),
                            "key": pem_wrap("PRIVATE KEY", &kp.serialize_der())
                        }],
                        "ech": {"enabled": true, "key": multi_pem}
                    }
                },
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let weneed_config_adapter::StreamSecurityPlan::Tls(srv_tls_plan) =
            parsed.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected TLS plan");
        };

        let poll = Duration::from_millis(20);
        let hs = crate::SocksHandshakePolicy::new(LOOPBACK_TIMEOUT, poll).unwrap();
        let sess = crate::SocksSessionPolicy::new(hs, LOOPBACK_TIMEOUT, poll).unwrap();
        let lp = SocksListenerPolicy::new(8, 16, poll, LOOPBACK_TIMEOUT, sess).unwrap();
        let doq_cfg = QuicDnsConfig::prepare(
            srv_tls_plan.raw_server().unwrap(),
            lp,
            Duration::from_secs(2),
            QuicDnsApplication::Doq,
        )
        .unwrap();
        let listener = doq_cfg.bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let dns_plan = crate::config_driven_dns::prepare_dns_plan(parsed.dns()).unwrap();
        let dns_parts =
            crate::config_driven_dns::spawn_configured_network_with_platform(&dns_plan, platform.clone())
                .unwrap();
        let dns_svc = TunDns::new(
            dns_parts.resolver,
            platform.network_authority().clone(),
            crate::tun_dns::TunDnsConfig::default(),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let stop_srv = stop.clone();
        let srv_task = tokio::spawn(async move { listener.run(dns_svc, &stop_srv).await });

        let make_quic_client_cfg = |ech_list: Vec<u8>| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let ech_cfg = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(ech_list),
                ALL_SUPPORTED_SUITES,
            )
            .unwrap();
            let mut tls_cli = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_ech(rustls::client::EchMode::Enable(ech_cfg))
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            tls_cli.alpn_protocols = vec![b"doq".to_vec()];
            let crypto =
                quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cli)).unwrap();
            quinn::ClientConfig::new(Arc::new(crypto))
        };

        // Positive: client using SECONDARY ECH key (config_id=22) completes DoQ handshake!
        let cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = tokio::time::timeout(
            LOOPBACK_TIMEOUT,
            cli_ep
                .connect_with(make_quic_client_cfg(cfg_secondary), srv_addr, "inner.doq.test")
                .unwrap(),
        )
        .await
        .expect("DoQ secondary ECH handshake timed out")
        .expect("DoQ secondary ECH handshake must succeed");
        conn.close(0u32.into(), b"ok");

        // Negative: client using unknown ECH key (config_id=99) must fail handshake!
        let bad_res = tokio::time::timeout(
            Duration::from_secs(2),
            cli_ep
                .connect_with(make_quic_client_cfg(cfg_unknown), srv_addr, "inner.doq.test")
                .unwrap(),
        )
        .await;
        assert!(
            matches!(bad_res, Ok(Err(_)) | Err(_)),
            "unknown ECH config_id must fail DoQ handshake"
        );

        cli_ep.close(0u32.into(), b"done");
        stop.cancel();
        tokio::time::timeout(LOOPBACK_TIMEOUT, srv_task)
            .await
            .expect("DoQ listener shutdown timed out")
            .expect("DoQ listener task panicked")
            .expect("DoQ listener shutdown failed");
        drop(std::net::UdpSocket::bind(srv_addr).expect("DoQ listener retained its UDP port"));
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "End-to-end DoQ post-migration ACL revalidation integration test"
    )]
    async fn a20_doq_revalidates_acl_on_stream_after_path_migration() {
        let mut params = rcgen::CertificateParams::new(vec!["doq.acl.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "doq-a20",
                "protocol": "vless",
                "listen": {
                    "address": "127.0.0.1",
                    "port": 18854,
                    "accessControl": {"denyIps": ["127.0.0.0/8"]}
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["doq"],
                        "certificates": [{
                            "cert": pem_wrap("CERTIFICATE", cert.der().as_ref()),
                            "key": pem_wrap("PRIVATE KEY", &kp.serialize_der())
                        }]
                    }
                },
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let weneed_config_adapter::StreamSecurityPlan::Tls(srv_tls_plan) =
            parsed.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected TLS plan");
        };
        let prepared =
            crate::raw_tls_config::prepared_server_with_admission(srv_tls_plan.raw_server().unwrap())
                .unwrap();

        let quic_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(prepared.current_config()).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let srv_ep =
            quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut tls_cli = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cli.alpn_protocols = vec![b"doq".to_vec()];
        let cli_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cli)).unwrap(),
        ));
        let cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();

        let (cli_conn_res, srv_conn_res) = tokio::join!(
            cli_ep.connect_with(cli_cfg, srv_addr, "doq.acl.test").unwrap(),
            async { srv_ep.accept().await.unwrap().await }
        );
        let cli_conn = cli_conn_res.unwrap();
        let srv_conn = srv_conn_res.unwrap();

        // Simulate post-handshake migration to a denied IP (127.0.0.1) by attaching a deny-loopback ACL
        // to the running DoqConnection (without initial peer_address_policy having blocked handshake).
        let deny_loopback = parsed.inbounds()[0].access_control().cloned().unwrap();
        let doq_limits = Arc::new(Limits {
            parents: Arc::new(Semaphore::new(4)),
            handshakes: Arc::new(Semaphore::new(4)),
            handshake_timeout: Duration::from_secs(2),
            query_timeout: Duration::from_secs(2),
            max_streams: 8,
            max_pending_handshakes: 4,
            tls: prepared,
            base_transport: Arc::new(quinn::TransportConfig::default()),
            acl: Some(deny_loopback),
            resource_budgets: None,
            listener_budget: None,
            memory_cost: 0,
            ech_cache: None,
        });
        let stop = CancellationToken::new();
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let dns_plan = crate::config_driven_dns::prepare_dns_plan(parsed.dns()).unwrap();
        let dns_parts =
            crate::config_driven_dns::spawn_configured_network_with_platform(&dns_plan, platform.clone())
                .unwrap();
        let doq_dns_svc = TunDns::new(
            dns_parts.resolver,
            platform.network_authority().clone(),
            crate::tun_dns::TunDnsConfig::default(),
        )
        .unwrap();
        let doq_task = tokio::spawn(
            DoqConnection {
                connection: srv_conn,
                service: doq_dns_svc,
                local_port: srv_addr.port(),
                stop: stop.clone(),
                limits: doq_limits,
                dangling: AtomicUsize::new(0),
                certificate: ClientCertificateAdmission::default(),
                _memory_guard: None,
                session_permit: Mutex::new(None),
            }
            .run(),
        );

        let (mut send, _recv) = cli_conn.open_bi().await.unwrap();
        let _ = send.write_all(&[0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).await;
        let _ = send.finish();
        let closed_err = tokio::time::timeout(LOOPBACK_TIMEOUT, cli_conn.closed())
            .await
            .expect("DoQ server must abruptly close connection when migrated peer IP is blocked by ACL");
        assert!(
            matches!(closed_err, quinn::ConnectionError::ApplicationClosed(_)),
            "expected application close on blocked migrated IP, got {closed_err:?}"
        );
        stop.cancel();
        tokio::time::timeout(LOOPBACK_TIMEOUT, doq_task)
            .await
            .expect("DoQ connection shutdown timed out")
            .expect("DoQ connection task panicked");
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies DoQ and DoH3 server bounded fixed windows, accurate QuicMemoryBudget cost, and global limits clamping"
    )]
    fn g24b_quic_dns_inbound_bounded_windows_memory_cost_and_global_limits() {
        use weneed_config_adapter::{
            DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
            DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, GeneralLimits, GeneralQuicLimits,
            NativeDnsInboundTransport, NativeQuicGeneralPlan,
        };

        let mut params = rcgen::CertificateParams::new(vec!["dns.g24b.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = pem_wrap("CERTIFICATE", cert.der().as_ref());
        let key_pem = pem_wrap("PRIVATE KEY", &kp.serialize_der());

        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "doq-in",
                    "protocol": "dns",
                    "listen": {"address": "127.0.0.1", "port": 24351},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "alpn": ["doq"],
                            "certificates": [{"cert": cert_pem, "key": key_pem}]
                        }
                    },
                    "settings": {"mode": "doq"}
                },
                {
                    "tag": "doh3-in",
                    "protocol": "dns",
                    "listen": {"address": "127.0.0.1", "port": 24352},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "alpn": ["h3"],
                            "certificates": [{"cert": cert_pem, "key": key_pem}]
                        }
                    },
                    "settings": {"mode": "doh3", "path": "/dns-query"}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let NativeDnsInboundTransport::Doq(doq_tls) = parsed.dns_inbounds()[0].transport() else {
            panic!("expected Doq inbound");
        };

        let poll = Duration::from_millis(20);
        let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let sess = crate::SocksSessionPolicy::new(hs, Duration::from_secs(2), poll).unwrap();
        let lp = SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(2), sess).unwrap();

        let no_budgets = Arc::new(crate::connection_budget::CoreResourceBudgets::from_limits(
            GeneralLimits::default(),
        ));
        let tight_budgets = Arc::new(crate::connection_budget::CoreResourceBudgets::from_limits(
            GeneralLimits {
                quic: GeneralQuicLimits {
                    max_memory_bytes: 0,
                    stream_receive_window_bytes: 32_768,
                    receive_window_bytes: 524_288,
                    send_window_bytes: 524_288,
                },
                ..GeneralLimits::default()
            },
        ));
        let large_budgets = Arc::new(crate::connection_budget::CoreResourceBudgets::from_limits(
            GeneralLimits {
                quic: GeneralQuicLimits {
                    max_memory_bytes: 0,
                    stream_receive_window_bytes: 8_388_608,
                    receive_window_bytes: 20_971_520,
                    send_window_bytes: 10_000_000,
                },
                ..GeneralLimits::default()
            },
        ));

        // 1. DoQ server defaults: 65,537 B stream / 1 MiB conn / 1 MiB send; memory_cost = 2 MiB.
        let doq_cfg = QuicDnsConfig::prepare_with_quic_and_budgets(
            doq_tls,
            lp,
            Duration::from_secs(2),
            QuicDnsApplication::Doq,
            NativeQuicGeneralPlan::default(),
            None,
            Some(Arc::clone(&no_budgets)),
            None,
        )
        .unwrap();
        let doq_dbg = format!("{:?}", doq_cfg.base_transport());
        assert!(
            doq_dbg.contains(&format!(
                "stream_receive_window: {DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW}"
            )),
            "{doq_dbg}"
        );
        assert!(
            doq_dbg.contains(&format!(
                "max_stream_receive_window: Some({DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW})"
            )),
            "{doq_dbg}"
        );
        assert!(
            doq_dbg.contains(&format!(
                "receive_window: {DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW}"
            )),
            "{doq_dbg}"
        );
        assert!(
            doq_dbg.contains(&format!(
                "max_receive_window: Some({DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW})"
            )),
            "{doq_dbg}"
        );
        assert!(
            doq_dbg.contains(&format!("send_window: {DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW}")),
            "{doq_dbg}"
        );
        assert_eq!(doq_cfg.memory_cost(), 2 * 1_048_576);

        // 2. DoQ server tight global limits clamp; large global limits never inflate.
        let doq_tight = QuicDnsConfig::prepare_with_quic_and_budgets(
            doq_tls,
            lp,
            Duration::from_secs(2),
            QuicDnsApplication::Doq,
            NativeQuicGeneralPlan::default(),
            None,
            Some(Arc::clone(&tight_budgets)),
            None,
        )
        .unwrap();
        let doq_tight_dbg = format!("{:?}", doq_tight.base_transport());
        assert!(doq_tight_dbg.contains("stream_receive_window: 32768"), "{doq_tight_dbg}");
        assert!(doq_tight_dbg.contains("max_stream_receive_window: Some(32768)"), "{doq_tight_dbg}");
        assert!(doq_tight_dbg.contains("receive_window: 524288"), "{doq_tight_dbg}");
        assert!(doq_tight_dbg.contains("max_receive_window: Some(524288)"), "{doq_tight_dbg}");
        assert!(doq_tight_dbg.contains("send_window: 524288"), "{doq_tight_dbg}");
        assert_eq!(doq_tight.memory_cost(), 1_048_576);

        let doq_large = QuicDnsConfig::prepare_with_quic_and_budgets(
            doq_tls,
            lp,
            Duration::from_secs(2),
            QuicDnsApplication::Doq,
            NativeQuicGeneralPlan::default(),
            None,
            Some(Arc::clone(&large_budgets)),
            None,
        )
        .unwrap();
        assert_eq!(doq_large.memory_cost(), 2 * 1_048_576);

        // 3. DoH3 server defaults (128 KiB stream / 2 MiB conn / 2 MiB send; memory_cost = 4 MiB) + clamping.
        #[cfg(feature = "transport-xhttp-h3")]
        {
            use weneed_config_adapter::{
                DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW,
                DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
            };

            let NativeDnsInboundTransport::Doh3(doh3_plan) = parsed.dns_inbounds()[1].transport()
            else {
                panic!("expected Doh3 inbound");
            };
            let doh3_tls = doh3_plan.tls().expect("doh3 tls");
            let doh3_cfg = QuicDnsConfig::prepare_with_quic_and_budgets(
                doh3_tls,
                lp,
                Duration::from_secs(2),
                QuicDnsApplication::Doh3(Arc::new(doh3_plan.clone())),
                NativeQuicGeneralPlan::default(),
                None,
                Some(Arc::clone(&no_budgets)),
                None,
            )
            .unwrap();
            let doh3_dbg = format!("{:?}", doh3_cfg.base_transport());
            assert!(
                doh3_dbg.contains(&format!(
                    "stream_receive_window: {DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW}"
                )),
                "{doh3_dbg}"
            );
            assert!(
                doh3_dbg.contains(&format!(
                    "max_stream_receive_window: Some({DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW})"
                )),
                "{doh3_dbg}"
            );
            assert!(
                doh3_dbg.contains(&format!(
                    "receive_window: {DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW}"
                )),
                "{doh3_dbg}"
            );
            assert!(
                doh3_dbg.contains(&format!(
                    "max_receive_window: Some({DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW})"
                )),
                "{doh3_dbg}"
            );
            assert!(
                doh3_dbg.contains(&format!("send_window: {DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW}")),
                "{doh3_dbg}"
            );
            assert_eq!(doh3_cfg.memory_cost(), 4 * 1_048_576);

            let doh3_tight = QuicDnsConfig::prepare_with_quic_and_budgets(
                doh3_tls,
                lp,
                Duration::from_secs(2),
                QuicDnsApplication::Doh3(Arc::new(doh3_plan.clone())),
                NativeQuicGeneralPlan::default(),
                None,
                Some(Arc::clone(&tight_budgets)),
                None,
            )
            .unwrap();
            assert_eq!(doh3_tight.memory_cost(), 1_048_576);

            let doh3_large = QuicDnsConfig::prepare_with_quic_and_budgets(
                doh3_tls,
                lp,
                Duration::from_secs(2),
                QuicDnsApplication::Doh3(Arc::new(doh3_plan.clone())),
                NativeQuicGeneralPlan::default(),
                None,
                Some(Arc::clone(&large_budgets)),
                None,
            )
            .unwrap();
            assert_eq!(doh3_large.memory_cost(), 4 * 1_048_576);
        }
    }
}
