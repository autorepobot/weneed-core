// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-safe QUIC Initial packet `ClientHello` capture for multi-key server ECH selection.
//!
//! Decodes RFC 9001 QUIC v1 (`0x00000001`) and RFC 9369 QUIC v2 (`0x6b3343cf`) Initial packets
//! using `rustls`'s built-in QUIC initial cipher suite, reassembles CRYPTO frames across single- or
//! multi-packet Initial flights (including PQ `X25519MLKEM768` + ECH), and wraps the reconstructed
//! TLS `ClientHello` handshake message into TLS record framing for
//! `weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use weneed_reality_server_flight::CancellationToken;

const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;
const MAX_TRACKED_HELLOS: usize = 512;
const MAX_CRYPTO_HELLO_BYTES: usize = 16_384;
const TLS_HANDSHAKE_RECORD_TYPE: u8 = 22;
const TLS_CLIENT_HELLO_TYPE: u8 = 1;

struct InitialHelloEntry {
    chunks: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
    complete_tls_records: Option<Vec<u8>>,
    notify: Arc<Notify>,
}

impl InitialHelloEntry {
    fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
            buffered_bytes: 0,
            complete_tls_records: None,
            notify: Arc::new(Notify::new()),
        }
    }

    fn insert_crypto(&mut self, offset: u64, data: &[u8]) {
        if self.complete_tls_records.is_some() || data.is_empty() {
            return;
        }
        let Ok(off_usize) = usize::try_from(offset) else {
            return;
        };
        if off_usize >= MAX_CRYPTO_HELLO_BYTES {
            return;
        }
        let max_keep = MAX_CRYPTO_HELLO_BYTES.saturating_sub(off_usize);
        let take_len = data.len().min(max_keep);
        let Some(slice) = data.get(..take_len) else {
            return;
        };
        if self.buffered_bytes.saturating_add(slice.len()) > MAX_CRYPTO_HELLO_BYTES * 2 {
            return;
        }
        let replace = self
            .chunks
            .get(&offset)
            .is_none_or(|existing| slice.len() > existing.len());
        if replace {
            if let Some(prev) = self.chunks.insert(offset, slice.to_vec()) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(prev.len());
            }
            self.buffered_bytes = self.buffered_bytes.saturating_add(slice.len());
        }
        self.try_complete();
    }

    fn try_complete(&mut self) {
        if self.complete_tls_records.is_some() {
            return;
        }
        let assembled = reassemble_contiguous_from_zero(&self.chunks, MAX_CRYPTO_HELLO_BYTES);
        let Some(&[hs_type, h1, h2, h3]) = assembled.first_chunk::<4>() else {
            return;
        };
        if hs_type != TLS_CLIENT_HELLO_TYPE {
            return;
        }
        let hs_len = (usize::from(h1) << 16) | (usize::from(h2) << 8) | usize::from(h3);
        let Some(total_len) = hs_len.checked_add(4) else {
            return;
        };
        if total_len > MAX_CRYPTO_HELLO_BYTES {
            return;
        }
        if let Some(hello_msg) = assembled.get(..total_len) {
            self.complete_tls_records = Some(wrap_handshake_in_tls_records(hello_msg));
            self.chunks.clear();
            self.buffered_bytes = 0;
            self.notify.notify_waiters();
        }
    }
}

fn reassemble_contiguous_from_zero(chunks: &BTreeMap<u64, Vec<u8>>, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for (&off_u64, bytes) in chunks {
        let Ok(off) = usize::try_from(off_u64) else {
            break;
        };
        if off > out.len() {
            break;
        }
        let skip = out.len().saturating_sub(off);
        if let Some(tail) = bytes.get(skip..) {
            let allow = cap.saturating_sub(out.len()).min(tail.len());
            if let Some(add) = tail.get(..allow) {
                out.extend_from_slice(add);
            }
        }
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// Wraps a raw TLS handshake message (`[0x01, len(3), body...]`) in standard 5-byte TLS
/// Handshake record header(s) compatible with `extract_outer_client_hello_ech_selector`.
#[must_use]
pub(crate) fn wrap_handshake_in_tls_records(handshake_msg: &[u8]) -> Vec<u8> {
    const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
    let mut out = Vec::with_capacity(handshake_msg.len().saturating_add(10));
    for chunk in handshake_msg.chunks(MAX_TLS_RECORD_PAYLOAD) {
        let len_u16 = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
        out.push(TLS_HANDSHAKE_RECORD_TYPE);
        out.push(0x03);
        out.push(0x01);
        out.extend_from_slice(&len_u16.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<(SocketAddr, Vec<u8>), InitialHelloEntry>,
    fifo: VecDeque<(SocketAddr, Vec<u8>)>,
}

impl CacheState {
    fn remove_entry(&mut self, key: &(SocketAddr, Vec<u8>)) -> Option<InitialHelloEntry> {
        self.fifo.retain(|candidate| candidate != key);
        self.entries.remove(key)
    }
}

/// Bounded per-endpoint cache of decrypted QUIC Initial `ClientHello` messages keyed by
/// `(canonical_peer_addr, orig_dst_cid)`.
#[derive(Default)]
pub(crate) struct QuicInitialHelloCache {
    state: Mutex<CacheState>,
}

impl QuicInitialHelloCache {
    /// Inspects one incoming UDP datagram and extracts any QUIC Initial `CRYPTO` frames.
    pub(crate) fn feed_datagram(&self, canonical_peer: SocketAddr, datagram: &[u8]) {
        let Some((dcid, fragments)) = extract_quic_initial_crypto_fragments(datagram) else {
            return;
        };
        if fragments.is_empty() {
            return;
        }
        let key = (canonical_peer, dcid);
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !st.entries.contains_key(&key) {
            if st.fifo.len() >= MAX_TRACKED_HELLOS
                && let Some(evict) = st.fifo.pop_front()
            {
                st.entries.remove(&evict);
            }
            st.fifo.push_back(key.clone());
            st.entries.insert(key.clone(), InitialHelloEntry::new());
        }
        if let Some(entry) = st.entries.get_mut(&key) {
            for (offset, data) in fragments {
                entry.insert_crypto(offset, &data);
            }
        }
    }

    /// Takes a completed TLS-record-wrapped `ClientHello` if already assembled; returns
    /// `Ok(Some(hello))` if complete, `Ok(None)` if no partial flight exists, or `Err(notify)`
    /// if a multi-packet Initial `ClientHello` is still awaiting trailing packets.
    pub(crate) fn try_take_or_waiter(
        &self,
        canonical_peer: SocketAddr,
        dcid: &[u8],
    ) -> Result<Option<Vec<u8>>, Arc<Notify>> {
        let key = (canonical_peer, dcid.to_vec());
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = st.entries.get(&key) else {
            return Ok(None);
        };
        if entry.complete_tls_records.is_some() {
            let removed = st.remove_entry(&key);
            return Ok(removed.and_then(|e| e.complete_tls_records));
        }
        Err(Arc::clone(&entry.notify))
    }

    /// Awaits completion of a multi-packet QUIC Initial `ClientHello` up to `max_wait`,
    /// returning the TLS-record-wrapped `ClientHello` if completed in time.
    pub(crate) async fn wait_for_client_hello(
        &self,
        canonical_peer: SocketAddr,
        dcid: &[u8],
        max_wait: Duration,
        stop: &CancellationToken,
    ) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            let notify = match self.try_take_or_waiter(canonical_peer, dcid) {
                Ok(hello) => return hello,
                Err(notify) => notify,
            };
            let notified = notify.notified();
            tokio::pin!(notified);
            // Register in the Tokio `Notify` waiter queue BEFORE re-checking so a concurrent
            // `feed_datagram` calling `notify_waiters()` cannot race and drop our wakeup.
            notified.as_mut().enable();
            if let Ok(hello) = self.try_take_or_waiter(canonical_peer, dcid) {
                return hello;
            }
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    self.remove(canonical_peer, dcid);
                    return None;
                }
                () = tokio::time::sleep_until(deadline) => {
                    let result = self.try_take_or_waiter(canonical_peer, dcid).ok().flatten();
                    self.remove(canonical_peer, dcid);
                    return result;
                }
                () = &mut notified => {}
            }
        }
    }

    fn remove(&self, canonical_peer: SocketAddr, dcid: &[u8]) {
        let key = (canonical_peer, dcid.to_vec());
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(st.remove_entry(&key));
    }
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let slice = buf.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    let mut val = u64::from(first & 0x3f);
    for &b in slice.get(1..)? {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

type QuicInitialFragments = (Vec<u8>, Vec<(u64, Vec<u8>)>);

fn extract_quic_initial_crypto_fragments(datagram: &[u8]) -> Option<QuicInitialFragments> {
    let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite()?,
        rustls::SupportedCipherSuite::Tls12(_) => return None,
    };

    let mut off = 0usize;
    let mut out_dcid: Option<Vec<u8>> = None;
    let mut fragments: Vec<(u64, Vec<u8>)> = Vec::new();

    while off < datagram.len() {
        let first_enc = *datagram.get(off)?;
        if (first_enc & 0x80) == 0 {
            break;
        }
        let header_slice = datagram.get(off..)?;
        if header_slice.len() < 7 {
            break;
        }
        let version = u32::from_be_bytes([
            *header_slice.get(1)?,
            *header_slice.get(2)?,
            *header_slice.get(3)?,
            *header_slice.get(4)?,
        ]);
        let pkt_type = (first_enc & 0x30) >> 4;
        let quic_ver = match (version, pkt_type) {
            (QUIC_VERSION_1, 0) => rustls::quic::Version::V1,
            (QUIC_VERSION_2, 1) => rustls::quic::Version::V2,
            _ => break,
        };

        let dcid_len = usize::from(*header_slice.get(5)?);
        if dcid_len > 20 {
            break;
        }
        let dcid_end = 6usize.checked_add(dcid_len)?;
        let dcid = header_slice.get(6..dcid_end)?;
        let scid_len = usize::from(*header_slice.get(dcid_end)?);
        if scid_len > 20 {
            break;
        }
        let mut pos = dcid_end.checked_add(1)?.checked_add(scid_len)?;
        if pos > header_slice.len() {
            break;
        }

        let token_len = usize::try_from(read_quic_varint(header_slice, &mut pos)?).ok()?;
        pos = pos.checked_add(token_len)?;
        if pos > header_slice.len() {
            break;
        }
        let pkt_len = usize::try_from(read_quic_varint(header_slice, &mut pos)?).ok()?;
        let pn_offset = pos;
        let pkt_end = pn_offset.checked_add(pkt_len)?;
        if pkt_end > header_slice.len() {
            break;
        }

        let keys = suite.keys(dcid, rustls::Side::Server, quic_ver);
        let sample_start = pn_offset.checked_add(4)?;
        let sample_len = keys.remote.header.sample_len();
        let sample_end = sample_start.checked_add(sample_len)?;
        if sample_end > pkt_end {
            break;
        }
        let sample = header_slice.get(sample_start..sample_end)?;
        let pn_raw = header_slice.get(pn_offset..pn_offset.checked_add(4)?)?;
        let mut pn_scratch = [0u8; 4];
        pn_scratch.copy_from_slice(pn_raw);
        let mut first = first_enc;
        if keys
            .remote
            .header
            .decrypt_in_place(sample, &mut first, &mut pn_scratch)
            .is_err()
        {
            break;
        }

        let pn_len = usize::from(first & 0x03) + 1;
        let mut pn = 0u64;
        for &b in pn_scratch.get(..pn_len)? {
            pn = (pn << 8) | u64::from(b);
        }
        let payload_start = pn_offset.checked_add(pn_len)?;
        if payload_start >= pkt_end {
            break;
        }

        let mut header = header_slice.get(..payload_start)?.to_vec();
        if let Some(h0) = header.first_mut() {
            *h0 = first;
        }
        if let (Some(dst), Some(src)) = (header.get_mut(pn_offset..payload_start), pn_scratch.get(..pn_len)) {
            dst.copy_from_slice(src);
        }

        let mut payload = header_slice.get(payload_start..pkt_end)?.to_vec();
        let Ok(plaintext) = keys.remote.packet.decrypt_in_place(pn, &header, &mut payload) else {
            break;
        };

        if out_dcid.is_none() {
            out_dcid = Some(dcid.to_vec());
        }
        parse_crypto_frames(plaintext, &mut fragments);
        off = off.checked_add(pkt_end)?;
    }

    out_dcid.map(|dcid| (dcid, fragments))
}

fn parse_crypto_frames(plaintext: &[u8], out: &mut Vec<(u64, Vec<u8>)>) {
    let mut cur = 0usize;
    while cur < plaintext.len() {
        let Some(frame_type) = read_quic_varint(plaintext, &mut cur) else {
            break;
        };
        match frame_type {
            // PADDING / PING
            0x00 | 0x01 => {}
            // ACK / ACK_ECN
            0x02 | 0x03 => {
                let Some(_) = read_quic_varint(plaintext, &mut cur) else { break };
                let Some(_) = read_quic_varint(plaintext, &mut cur) else { break };
                let Some(range_count) = read_quic_varint(plaintext, &mut cur) else { break };
                let Some(_) = read_quic_varint(plaintext, &mut cur) else { break };
                let mut ok = true;
                for _ in 0..range_count {
                    if read_quic_varint(plaintext, &mut cur).is_none()
                        || read_quic_varint(plaintext, &mut cur).is_none()
                    {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03
                    && (read_quic_varint(plaintext, &mut cur).is_none()
                        || read_quic_varint(plaintext, &mut cur).is_none()
                        || read_quic_varint(plaintext, &mut cur).is_none())
                {
                    break;
                }
            }
            // CRYPTO
            0x06 => {
                let Some(offset) = read_quic_varint(plaintext, &mut cur) else { break };
                let Some(len_u64) = read_quic_varint(plaintext, &mut cur) else { break };
                let Ok(len) = usize::try_from(len_u64) else { break };
                let Some(end) = cur.checked_add(len) else { break };
                let Some(data) = plaintext.get(cur..end) else { break };
                out.push((offset, data.to_vec()));
                cur = end;
            }
            // CONNECTION_CLOSE (0x1c / 0x1d) or unexpected frame inside Initial
            _ => break,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "synthetic QUIC/TLS/ECH test builders encode small bounded lengths"
)]
pub(crate) mod test_support {
    use super::{QUIC_VERSION_2, TLS_CLIENT_HELLO_TYPE};
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    use base64ct::{Base64, Encoding as _};
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    use rustls::crypto::hpke::Hpke as _;

    fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
        if v < (1 << 6) {
            out.push(v as u8);
        } else if v < (1 << 14) {
            out.extend_from_slice(&((0b01 << 14) | (v as u16)).to_be_bytes());
        } else {
            out.extend_from_slice(&((0b10 << 30) | (v as u32)).to_be_bytes());
        }
    }

    pub(crate) fn encrypt_client_initial(
        version: u32,
        dcid: &[u8],
        pn: u64,
        crypto_offset: u64,
        crypto_data: &[u8],
    ) -> Vec<u8> {
        let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
            rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().unwrap(),
            rustls::SupportedCipherSuite::Tls12(_) => unreachable!(),
        };
        let quic_ver = if version == QUIC_VERSION_2 {
            rustls::quic::Version::V2
        } else {
            rustls::quic::Version::V1
        };
        let keys = suite.keys(dcid, rustls::Side::Client, quic_ver);

        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO
        encode_quic_varint(crypto_offset, &mut plaintext);
        encode_quic_varint(crypto_data.len() as u64, &mut plaintext);
        plaintext.extend_from_slice(crypto_data);
        while plaintext.len() < 32 {
            plaintext.push(0x00); // PADDING so sample is well in bounds
        }

        let tag_len = keys.local.packet.tag_len();
        let pn_bytes = (pn as u16).to_be_bytes(); // 2-byte PN => low bits = 0x01
        let pkt_type_bits = if version == QUIC_VERSION_2 { 0x10 } else { 0x00 };
        let first_plain = 0xc0 | pkt_type_bits | 0x01;

        let mut header = Vec::new();
        header.push(first_plain);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid_len
        header.push(0); // token_len
        let pkt_len = (pn_bytes.len() + plaintext.len() + tag_len) as u64;
        encode_quic_varint(pkt_len, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut payload = plaintext;
        let tag = keys
            .local
            .packet
            .encrypt_in_place(pn, &header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());

        let mut packet = header;
        packet.extend_from_slice(&payload);

        let sample_start = pn_offset + 4;
        let sample_len = keys.local.header.sample_len();
        let sample = packet[sample_start..sample_start + sample_len].to_vec();
        let mut first = packet[0];
        let mut pn_mask_buf = [packet[pn_offset], packet[pn_offset + 1]];
        keys.local
            .header
            .encrypt_in_place(&sample, &mut first, &mut pn_mask_buf)
            .unwrap();
        packet[0] = first;
        packet[pn_offset] = pn_mask_buf[0];
        packet[pn_offset + 1] = pn_mask_buf[1];
        packet
    }

    pub(crate) fn build_synthetic_ech_client_hello(
        config_id: u8,
        kdf_id: u16,
        aead_id: u16,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[1, 0]); // compression

        let mut ech_ext_data = Vec::new();
        ech_ext_data.push(0x00); // ECHClientHelloType::outer
        ech_ext_data.extend_from_slice(&kdf_id.to_be_bytes());
        ech_ext_data.extend_from_slice(&aead_id.to_be_bytes());
        ech_ext_data.push(config_id);
        ech_ext_data.extend_from_slice(&[0u8; 8]); // enc/payload stub

        let mut exts = Vec::new();
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        exts.extend_from_slice(&(ech_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ech_ext_data);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let len = body.len();
        let mut hs = vec![
            TLS_CLIENT_HELLO_TYPE,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    /// Generates an Xray-style base64 binary ECH server keyset containing multiple X25519 keys.
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    pub(crate) fn build_multi_key_ech_keys_b64(specs: &[(u8, &str)]) -> String {
        let mut raw = Vec::new();
        for &(config_id, public_name) in specs {
            let (pk, sk) = rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128
                .generate_key_pair()
                .unwrap();
            let mut contents = Vec::new();
            contents.push(config_id);
            contents.extend_from_slice(&0x0020u16.to_be_bytes()); // X25519 KEM
            contents.extend_from_slice(&(pk.0.len() as u16).to_be_bytes());
            contents.extend_from_slice(&pk.0);
            contents.extend_from_slice(&4u16.to_be_bytes()); // 1 cipher suite
            contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
            contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
            contents.push(64); // maximum_name_length
            contents.push(public_name.len() as u8);
            contents.extend_from_slice(public_name.as_bytes());
            contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

            let mut ech_cfg = Vec::with_capacity(4 + contents.len());
            ech_cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
            ech_cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
            ech_cfg.extend_from_slice(&contents);

            let sk_bytes = sk.secret_bytes();
            raw.extend_from_slice(&(sk_bytes.len() as u16).to_be_bytes());
            raw.extend_from_slice(sk_bytes);
            raw.extend_from_slice(&(ech_cfg.len() as u16).to_be_bytes());
            raw.extend_from_slice(&ech_cfg);
        }
        Base64::encode_string(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{build_synthetic_ech_client_hello, encrypt_client_initial};
    use super::*;
    use weneed_tls_certs::raw_tls_config::extract_outer_client_hello_ech_selector;

    #[test]
    fn extracts_ech_selector_from_single_and_fragmented_v1_and_v2_initial_packets() {
        let peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let hello = build_synthetic_ech_client_hello(0x7a, 0x0001, 0x0003);

        // Single-packet QUIC v1
        let cache = QuicInitialHelloCache::default();
        let pkt = encrypt_client_initial(QUIC_VERSION_1, &dcid, 1, 0, &hello);
        cache.feed_datagram(peer, &pkt);
        let wrapped = cache
            .try_take_or_waiter(peer, &dcid)
            .expect("single-packet complete")
            .expect("hello present");
        assert_eq!(
            extract_outer_client_hello_ech_selector(&wrapped),
            Some((0x7a, 0x0001, 0x0003))
        );

        // Fragmented 2-packet out-of-order QUIC v2
        let mid = hello.len() / 2;
        let pkt2 = encrypt_client_initial(QUIC_VERSION_2, &dcid, 2, mid as u64, &hello[mid..]);
        let pkt1 = encrypt_client_initial(QUIC_VERSION_2, &dcid, 1, 0, &hello[..mid]);
        cache.feed_datagram(peer, &pkt2);
        assert!(cache.try_take_or_waiter(peer, &dcid).is_err());
        cache.feed_datagram(peer, &pkt1);
        let wrapped2 = cache
            .try_take_or_waiter(peer, &dcid)
            .expect("fragmented complete")
            .expect("hello present");
        assert_eq!(
            extract_outer_client_hello_ech_selector(&wrapped2),
            Some((0x7a, 0x0001, 0x0003))
        );
    }

    #[test]
    fn completed_and_cancelled_hello_removal_keeps_fifo_coherent() {
        let cache = QuicInitialHelloCache::default();
        let peer: SocketAddr = "127.0.0.1:41236".parse().unwrap();
        let dcid = [0x42_u8; 8];
        let key = (peer, dcid.to_vec());
        for _ in 0..MAX_TRACKED_HELLOS * 2 {
            let mut state = cache.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.entries.insert(
                key.clone(),
                InitialHelloEntry {
                    complete_tls_records: Some(Vec::new()),
                    ..InitialHelloEntry::new()
                },
            );
            state.fifo.push_back(key.clone());
            drop(state);
            assert!(matches!(cache.try_take_or_waiter(peer, &dcid), Ok(Some(_))));
        }
        let mut state = cache.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(state.entries.is_empty());
        assert!(state.fifo.is_empty(), "completed takes left stale FIFO keys");
        state.entries.insert(key.clone(), InitialHelloEntry::new());
        state.fifo.push_back(key.clone());
        drop(state);
        cache.remove(peer, &dcid);
        let state = cache.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(state.entries.is_empty());
        assert!(state.fifo.is_empty(), "cancelled waits left stale FIFO keys");
    }

    #[tokio::test]
    async fn wait_for_client_hello_wakes_promptly_on_concurrent_fragment_completion() {
        let peer: SocketAddr = "127.0.0.1:41235".parse().unwrap();
        let dcid = [0x99u8; 8];
        let hello = build_synthetic_ech_client_hello(0x5b, 0x0001, 0x0001);
        let mid = hello.len() / 2;
        let pkt1 = encrypt_client_initial(QUIC_VERSION_1, &dcid, 1, 0, &hello[..mid]);
        let pkt2 = encrypt_client_initial(QUIC_VERSION_1, &dcid, 2, mid as u64, &hello[mid..]);

        let cache = Arc::new(QuicInitialHelloCache::default());
        cache.feed_datagram(peer, &pkt1);

        let cache_c = Arc::clone(&cache);
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            cache_c.feed_datagram(peer, &pkt2);
        });

        let stop = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let wrapped = cache
            .wait_for_client_hello(peer, &dcid, Duration::from_secs(2), &stop)
            .await
            .expect("wait_for_client_hello should complete upon second fragment");
        feeder.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "wait_for_client_hello should wake promptly without stalling to timeout"
        );
        assert_eq!(
            extract_outer_client_hello_ech_selector(&wrapped),
            Some((0x5b, 0x0001, 0x0001))
        );
    }
}
