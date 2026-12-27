#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Runtime protocol sniffers (`route.rules[].action: { "type": "sniff" }`).
//!
//! Provides:
//! - QUIC v1 (`0x0000_0001`) and QUIC v2 (`0x6b33_43cf`, RFC 9369) Initial packet decryption,
//!   header protection removal (`AesEcbBlockCipher`), coalesced datagram parsing, and bounded
//!   multi-packet `CRYPTO` frame reassembly for TLS 1.3 `ClientHello` SNI & client identification.
//! - Stateful per-flow UDP sniffing (QUIC + DTLS/DNS/STUN/BitTorrent/NTP).
//! - Non-blocking / timeout-bounded async TCP stream sniffing returning [`PrefixedIo`] so every
//!   sniffed byte is replayed verbatim without losing data, with plaintext server-first port
//!   avoidance (`21`/`25`/`110`/`143`/`220`/`587`/`3306`/`5900..=5909`, excluding implicit TLS
//!   `465`/`993`/`995`).
//! - `excludeRuleSets` filtering and high-trust original domain protection.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};
use weneed_routing_core::{
    Destination, DomainName, Host, HttpRequestAttrs, RouteStepDriver, SniffOutcome, SniffProtocol,
    SniffProtocolMask, SniffResult, SniffRulePlan, is_plaintext_server_first_port,
    parse_client_hello_sni, sniff_tcp_bytes, sniff_udp_datagram,
};

use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::shadowsocks_crypto::AesEcbBlockCipher;

const MAX_TCP_SNIFF_BYTES: usize = 8192;
const MAX_QUIC_CRYPTO_BYTES: usize = 16 * 1024;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

struct FixedKeyLen(usize);

impl KeyType for FixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Result<(), ()> {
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
        .expand(&info_slices, FixedKeyLen(out.len()))
        .map_err(|_| ())?;
    okm.fill(out).map_err(|_| ())
}

fn derive_quic_client_initial_keys(
    version: u32,
    dcid: &[u8],
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let (salt_bytes, key_label, iv_label, hp_label) = match version {
        QUIC_V1 => (
            &QUIC_V1_INITIAL_SALT,
            b"tls13 quic key".as_slice(),
            b"tls13 quic iv".as_slice(),
            b"tls13 quic hp".as_slice(),
        ),
        QUIC_V2 => (
            &QUIC_V2_INITIAL_SALT,
            b"tls13 quicv2 key".as_slice(),
            b"tls13 quicv2 iv".as_slice(),
            b"tls13 quicv2 hp".as_slice(),
        ),
        _ => return None,
    };
    let initial_prk = Salt::new(HKDF_SHA256, salt_bytes).extract(dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"tls13 client in", &mut client_secret).ok()?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key).ok()?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv).ok()?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp).ok()?;
    Some((key, iv, hp))
}

fn read_quic_varint(input: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *input.get(*cursor)?;
    let prefix = first >> 6;
    let len = 1_usize << prefix;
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

/// Bounded in-order reassembler for TLS handshake `CRYPTO` stream slices delivered across
/// one or more QUIC Initial packets (possibly coalesced or reordered).
#[derive(Clone, Debug, Default)]
pub struct QuicCryptoAssembler {
    chunks: BTreeMap<usize, Vec<u8>>,
    contiguous: Vec<u8>,
    client_hello_seen_non_ch: bool,
}

impl QuicCryptoAssembler {
    fn insert(&mut self, offset: usize, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(end) = offset.checked_add(data.len()) else {
            return false;
        };
        if end > MAX_QUIC_CRYPTO_BYTES {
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
        let queued = self.chunks.entry(offset).or_default();
        if let Some(tail) = data.get(queued.len()..) {
            queued.extend_from_slice(tail);
        }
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

    fn try_parse_client_hello(&mut self) -> SniffOutcome {
        if self.client_hello_seen_non_ch {
            return SniffOutcome::NotMatched;
        }
        let Some(&first) = self.contiguous.first() else {
            return SniffOutcome::NeedMoreData;
        };
        if first != 0x01 {
            self.client_hello_seen_non_ch = true;
            return SniffOutcome::NotMatched;
        }
        let Some(&[_, b1, b2, b3]) = self.contiguous.first_chunk::<4>() else {
            return SniffOutcome::NeedMoreData;
        };
        let msg_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
        if !(38..=MAX_QUIC_CRYPTO_BYTES).contains(&msg_len) {
            self.client_hello_seen_non_ch = true;
            return SniffOutcome::NotMatched;
        }
        let Some(body) = self.contiguous.get(4..4 + msg_len) else {
            return SniffOutcome::NeedMoreData;
        };
        if let Some(domain) = parse_client_hello_sni(body) {
            SniffOutcome::Matched(SniffResult {
                protocol: SniffProtocol::Quic,
                domain,
                client: detect_quic_client_fingerprint(body),
                http_attrs: None,
            })
        } else {
            self.client_hello_seen_non_ch = true;
            SniffOutcome::NotMatched
        }
    }
}

fn detect_quic_client_fingerprint(ch_body: &[u8]) -> Option<Box<str>> {
    // Walk TLS 1.3 ClientHello extensions gently to check ALPS (0x4469), delegated credentials (0x0022),
    // compressed certs (0x001b), QUIC transport parameters (0x0039 / 0xffa5), and GREASE values.
    let rest = ch_body.get(34..)?;
    let (&sid_len, rest) = rest.split_first()?;
    let (_, rest) = rest.split_at_checked(usize::from(sid_len))?;
    let (&[cs_hi, cs_lo], rest) = rest.split_first_chunk::<2>()?;
    let cs_len = usize::from(u16::from_be_bytes([cs_hi, cs_lo]));
    let (_, rest) = rest.split_at_checked(cs_len)?;
    let (&comp_len, rest) = rest.split_first()?;
    let (_, rest) = rest.split_at_checked(usize::from(comp_len))?;
    let (&[ext_hi, ext_lo], rest) = rest.split_first_chunk::<2>()?;
    let ext_total = usize::from(u16::from_be_bytes([ext_hi, ext_lo]));
    let (mut exts, _) = rest.split_at_checked(ext_total)?;

    let mut has_grease_ext = false;
    let mut has_alps = false;
    let mut has_compress_cert = false;
    let mut has_delegated_creds = false;
    let mut has_record_size_limit = false;
    let mut has_quic_tp = false;
    let mut has_session_ticket = false;

    while let Some((&[ty_hi, ty_lo, len_hi, len_lo], after_hdr)) = exts.split_first_chunk::<4>() {
        let ext_type = u16::from_be_bytes([ty_hi, ty_lo]);
        let ext_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let Some((_, next_exts)) = after_hdr.split_at_checked(ext_len) else {
            break;
        };
        if (ext_type & 0x0f0f) == 0x0a0a && ((ext_type >> 8) == (ext_type & 0xff)) {
            has_grease_ext = true;
        }
        match ext_type {
            0x4469 => has_alps = true,
            0x001b => has_compress_cert = true,
            0x0022 => has_delegated_creds = true,
            0x001c => has_record_size_limit = true,
            0x0023 => has_session_ticket = true,
            0x0039 | 0xffa5 => has_quic_tp = true,
            _ => {}
        }
        exts = next_exts;
    }

    if !has_quic_tp {
        return None;
    }
    if has_alps && has_grease_ext {
        Some(Box::from("chromium"))
    } else if has_delegated_creds || has_record_size_limit {
        Some(Box::from("firefox"))
    } else if has_grease_ext && has_compress_cert {
        Some(Box::from("safari"))
    } else if !has_grease_ext && !has_session_ticket {
        Some(Box::from("quic-go"))
    } else {
        None
    }
}

/// Stateful per-flow UDP protocol sniffer supporting multi-packet QUIC Initial assembly plus
/// single-packet DTLS, DNS, STUN, `BitTorrent`, and NTP detection.
#[derive(Clone, Debug, Default)]
pub struct QuicUdpSniffer {
    crypto: QuicCryptoAssembler,
}

impl QuicUdpSniffer {
    /// Feeds one client UDP datagram into the sniffer.
    pub fn feed(
        &mut self,
        datagram: &[u8],
        mask: SniffProtocolMask,
    ) -> SniffOutcome {
        if datagram.is_empty() || !mask.has_any_udp() {
            return SniffOutcome::NotMatched;
        }

        let mut quic_need_more = false;
        if mask.contains(SniffProtocol::Quic) && datagram.first().is_some_and(|b| b & 0x80 != 0) {
            match self.feed_quic_datagram(datagram) {
                SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
                SniffOutcome::NeedMoreData => quic_need_more = true,
                SniffOutcome::NotMatched => {}
            }
        }

        if let Some(res) = sniff_udp_datagram(datagram, mask) {
            return SniffOutcome::Matched(res);
        }

        if quic_need_more {
            SniffOutcome::NeedMoreData
        } else {
            SniffOutcome::NotMatched
        }
    }

    fn feed_quic_datagram(&mut self, datagram: &[u8]) -> SniffOutcome {
        let mut offset = 0_usize;
        let mut decoded_any = false;
        while let Some(slice) = datagram.get(offset..) {
            let Some(&[first, v0, v1, v2, v3]) = slice.first_chunk::<5>() else {
                break;
            };
            if slice.len() < 7 || (first & 0x80) == 0 {
                break;
            }
            let version = u32::from_be_bytes([v0, v1, v2, v3]);
            let is_initial = match version {
                QUIC_V1 => ((first & 0x30) >> 4) == 0x00,
                QUIC_V2 => ((first & 0x30) >> 4) == 0x01,
                _ => false,
            };
            let mut cur = 5_usize;
            let dcid_len = usize::from(*slice.get(cur).unwrap_or(&255));
            cur += 1;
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
            let scid_len = usize::from(scid_len_u8);
            cur += 1;
            if scid_len > 20 || cur.saturating_add(scid_len) > slice.len() {
                break;
            }
            cur += scid_len;

            if is_initial {
                let Some(token_len_u64) = read_quic_varint(slice, &mut cur) else {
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

            let Some(payload_len_u64) = read_quic_varint(slice, &mut cur) else {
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
                && let Some(plaintext) = decrypt_quic_initial_packet(pkt_slice, version, dcid, pn_offset)
                && parse_quic_crypto_frames(&plaintext, &mut self.crypto)
            {
                decoded_any = true;
                match self.crypto.try_parse_client_hello() {
                    SniffOutcome::Matched(res) => return SniffOutcome::Matched(res),
                    SniffOutcome::NotMatched => return SniffOutcome::NotMatched,
                    SniffOutcome::NeedMoreData => {}
                }
            }

            offset += pkt_end;
        }

        if decoded_any {
            self.crypto.try_parse_client_hello()
        } else {
            SniffOutcome::NotMatched
        }
    }
}

fn decrypt_quic_initial_packet(
    packet: &[u8],
    version: u32,
    dcid: &[u8],
    pn_offset: usize,
) -> Option<Vec<u8>> {
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let sample: [u8; 16] = packet.get(sample_start..sample_end)?.try_into().ok()?;
    let (key, iv, hp_key) = derive_quic_client_initial_keys(version, dcid)?;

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

fn parse_quic_crypto_frames(plaintext: &[u8], assembler: &mut QuicCryptoAssembler) -> bool {
    let mut cur = 0_usize;
    let mut saw_crypto = false;
    while cur < plaintext.len() {
        let Some(frame_type) = read_quic_varint(plaintext, &mut cur) else {
            return false;
        };
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                let Some(_largest) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(_delay) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(count) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(_first_range) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                for _ in 0..count {
                    let Some(_gap) = read_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_range) = read_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                }
                if frame_type == 0x03 {
                    let Some(_ect0) = read_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_ect1) = read_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                    let Some(_ce) = read_quic_varint(plaintext, &mut cur) else {
                        return saw_crypto;
                    };
                }
            }
            0x06 => {
                let Some(offset_u64) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let Some(len_u64) = read_quic_varint(plaintext, &mut cur) else {
                    return saw_crypto;
                };
                let (Ok(offset), Ok(len)) = (usize::try_from(offset_u64), usize::try_from(len_u64))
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

/// Sniffs initial stream bytes on a borrowed async TCP reader within `plan.timeout_ms`.
///
/// Returns every byte read from `io` alongside any matched [`SniffResult`]; callers MUST replay
/// the returned bytes ahead of subsequent reads from `io` so timeouts, EOF, or unmatched protocols
/// never lose traffic. Plaintext server-first ports perform a 0 ms non-blocking buffer probe only
/// (explicitly excluding implicit TLS ports `465`/`993`/`995`).
pub async fn sniff_tcp_stream_ref<IO>(
    io: &mut IO,
    dst_port: u16,
    plan: &SniffRulePlan,
    capture_http_attrs: bool,
    already_sniffed: bool,
    cancel: &weneed_reality_server_flight::CancellationToken,
) -> (Vec<u8>, Option<SniffResult>)
where
    IO: AsyncRead + Unpin,
{
    if already_sniffed
        || cancel.is_cancelled()
        || plan.protocols.is_empty()
        || !plan.protocols.has_any_tcp()
    {
        return (Vec::new(), None);
    }

    let mut buf = Vec::<u8>::with_capacity(1024);

    if is_plaintext_server_first_port(dst_port) {
        let mut scratch = [0u8; 2048];
        let mut immediate_read = 0_usize;
        let _ = std::future::poll_fn(|cx| {
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *io).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    immediate_read = rbuf.filled().len();
                    Poll::Ready(Ok::<(), std::io::Error>(()))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Ready(Ok(())),
            }
        })
        .await;
        if immediate_read > 0
            && let Some(filled) = scratch.get(..immediate_read)
        {
            buf.extend_from_slice(filled);
            if let SniffOutcome::Matched(res) =
                sniff_tcp_bytes(&buf, plan.protocols, capture_http_attrs)
            {
                return (buf, Some(res));
            }
        }
        return (buf, None);
    }

    let deadline = Instant::now() + Duration::from_millis(plan.timeout_ms.max(1));
    let mut result = None;
    let mut scratch = [0u8; 2048];

    while buf.len() < MAX_TCP_SNIFF_BYTES {
        let cap = (MAX_TCP_SNIFF_BYTES - buf.len()).min(scratch.len());
        let Some(read_buf) = scratch.get_mut(..cap) else {
            break;
        };
        let read_step = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = timeout_at(deadline, io.read(read_buf)) => res,
        };
        match read_step {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                let Some(filled) = scratch.get(..n) else {
                    break;
                };
                buf.extend_from_slice(filled);
                match sniff_tcp_bytes(&buf, plan.protocols, capture_http_attrs) {
                    SniffOutcome::Matched(matched) => {
                        result = Some(matched);
                        break;
                    }
                    SniffOutcome::NotMatched => break,
                    SniffOutcome::NeedMoreData => {}
                }
            }
        }
    }

    (buf, result)
}

/// Sniffs initial stream bytes on an async TCP transport within `plan.timeout_ms`.
///
/// Always returns a [`PrefixedIo`] wrapping every read byte unchanged so timeouts, EOF, or
/// unmatched protocols never lose traffic. Plaintext server-first ports perform a 0 ms non-blocking
/// buffer probe only (explicitly excluding implicit TLS ports `465`/`993`/`995`).
pub async fn sniff_tcp_stream<IO>(
    mut io: IO,
    dst_port: u16,
    plan: &SniffRulePlan,
    capture_http_attrs: bool,
    already_sniffed: bool,
) -> (PrefixedIo<IO>, Option<SniffResult>)
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let cancel = weneed_reality_server_flight::CancellationToken::new();
    let (buf, result) =
        sniff_tcp_stream_ref(&mut io, dst_port, plan, capture_http_attrs, already_sniffed, &cancel)
            .await;
    (
        PrefixedIo {
            io,
            prefix: Bytes::from(buf),
        },
        result,
    )
}

/// Applies a completed [`SniffResult`] onto rule evaluation state and destination.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AppliedSniffMetadata {
    pub protocol: Option<SniffProtocol>,
    pub client: Option<Box<str>>,
    pub http_attrs: Option<HttpRequestAttrs>,
    pub sniffed_domain: Option<DomainName>,
    pub overridden: bool,
}

/// Merges sniff output into destination, `RouteStepDriver`, and ingress metadata while enforcing
/// `excludeRuleSets` and high-trust original domain protection.
pub fn apply_sniff_result(
    res: SniffResult,
    plan: &SniffRulePlan,
    target: &mut Destination,
    has_high_trust_domain: bool,
    driver: &mut RouteStepDriver<'_>,
) -> AppliedSniffMetadata {
    let mut meta = AppliedSniffMetadata {
        protocol: Some(res.protocol),
        client: res.client,
        http_attrs: res.http_attrs,
        sniffed_domain: None,
        overridden: false,
    };

    let Some(raw_domain) = res.domain.as_deref() else {
        return meta;
    };
    let Ok(domain) = DomainName::new(raw_domain) else {
        return meta;
    };

    // Spec: excludeRuleSets match discards sniffed domain and suppresses overrideDest, while
    // retaining detected protocol/client/httpAttrs.
    if plan.is_domain_excluded(&domain) {
        return meta;
    }

    // Protect high-trust inbound domain (explicit domain target or FakeIP-restored domain)
    // when `overrideDest` is false.
    if has_high_trust_domain && !plan.override_dest {
        return meta;
    }

    if plan.override_dest {
        *target = Destination::new(target.network(), Host::Domain(domain.clone()), target.port());
        driver.record_sniff_domain_override();
        meta.overridden = true;
    }
    meta.sniffed_domain = Some(domain);
    meta
}

#[cfg(test)]
#[path = "unit_tests/inline/sniffer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests/quic_crypto_overlap_reassembly_tests.rs"]
mod quic_crypto_overlap_reassembly_tests;
