// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand,
};
use bytes::{Buf, BufMut, Bytes};
use weneed_config_adapter::{MkcpMode, MkcpPlan};
use zeroize::Zeroizing;

use weneed_stream_transport::udp_fake_header::UdpFakeHeaderCodec;

pub const MAX_UDP_DATAGRAM: usize = u16::MAX as usize;
const MAX_WIRE: usize = 2048;
pub(super) const DATA_HEADER: usize = 18;
const ACK_LIMIT: usize = 128;
const SIMPLE_OVERHEAD: usize = 6;
const NONCE: usize = 12;
const TAG: usize = 16;
const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_KEY_LEN: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Control {
    Terminate = 2,
    Ping = 3,
}

pub(super) struct Segment {
    pub(super) close: bool,
    pub(super) body: SegmentBody,
}

pub(super) enum SegmentBody {
    Data {
        stamp: u32,
        number: u32,
        first_unacknowledged: u32,
        payload: Bytes,
    },
    Ack {
        window: u32,
        next: u32,
        stamp: u32,
        numbers: Vec<u32>,
    },
    Control {
        command: Control,
        first_unacknowledged: u32,
        next: u32,
    },
}

pub struct Packet {
    pub conversation: u16,
    segments: Vec<Segment>,
}

impl Packet {
    // A client can send a ping before its first VLESS bytes. Only data in
    // the initial receive window can reserve a new server session.
    #[must_use]
    pub fn starts_stream(&self) -> bool {
        self.segments.iter().any(|segment| {
            matches!(segment.body, SegmentBody::Data { number, first_unacknowledged: 0, .. }
                if number < super::session::RX_WINDOW)
        })
    }

    pub(super) fn into_segments(self) -> impl Iterator<Item = Segment> {
        self.segments.into_iter()
    }
}

enum Encryption {
    Bare,
    Simple,
    Seed(Option<LessSafeKey>),
}

struct SalamanderMask {
    psk: Zeroizing<Box<[u8]>>,
}

impl SalamanderMask {
    fn new(password: &str) -> Self {
        Self {
            psk: Zeroizing::new(password.as_bytes().to_vec().into_boxed_slice()),
        }
    }

    fn key_for_salt(&self, salt: [u8; SALAMANDER_SALT_LEN]) -> [u8; SALAMANDER_KEY_LEN] {
        let mut input = Vec::with_capacity(self.psk.len() + SALAMANDER_SALT_LEN);
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(&salt);
        crate::hysteria2::blake2b::blake2b_256(&input)
    }

    fn obfuscate(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::fill(&mut salt).map_err(io::Error::other)?;
        let key = self.key_for_salt(salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        for (byte, &mask) in payload.iter().zip(key.iter().cycle()) {
            out.push(byte ^ mask);
        }
        Ok(out)
    }

    fn deobfuscate_in_place<'a>(&self, wire: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let (salt, body) = wire.split_first_chunk_mut::<SALAMANDER_SALT_LEN>()?;
        if body.is_empty() {
            return None;
        }
        let key = self.key_for_salt(*salt);
        for (byte, &mask) in body.iter_mut().zip(key.iter().cycle()) {
            *byte ^= mask;
        }
        Some(body)
    }
}

pub struct Codec {
    encryption: Encryption,
    header: UdpFakeHeaderCodec,
    salamander: Option<SalamanderMask>,
}

impl Codec {
    #[cfg(test)]
    pub(super) fn simple() -> Self {
        Self {
            encryption: Encryption::Simple,
            header: UdpFakeHeaderCodec::None,
            salamander: None,
        }
    }

    pub(super) fn from_plan(plan: &MkcpPlan) -> Self {
        let encryption = match (plan.mode(), plan.seed()) {
            (MkcpMode::Bare, _) => Encryption::Bare,
            (MkcpMode::Legacy, None) => Encryption::Simple,
            (MkcpMode::Legacy, Some(seed)) => {
                let hash = digest(&SHA256, seed.as_bytes());
                let key = hash
                    .as_ref()
                    .first_chunk::<16>()
                    .and_then(|key_bytes| UnboundKey::new(&AES_128_GCM, key_bytes).ok())
                    .map(LessSafeKey::new);
                Encryption::Seed(key)
            }
        };
        let header = UdpFakeHeaderCodec::from_plan(plan.header());
        let salamander = plan.obfs().password().map(SalamanderMask::new);
        Self {
            encryption,
            header,
            salamander,
        }
    }

    pub(super) fn overhead(&self) -> usize {
        let enc = match &self.encryption {
            Encryption::Bare => 0,
            Encryption::Simple => SIMPLE_OVERHEAD,
            Encryption::Seed(_) => NONCE + TAG,
        };
        let obfs = if self.salamander.is_some() {
            SALAMANDER_SALT_LEN
        } else {
            0
        };
        enc + self.header.overhead() + obfs
    }

    pub(super) fn seal(&self, payload: Vec<u8>) -> io::Result<Vec<u8>> {
        let encrypted = match &self.encryption {
            Encryption::Bare => payload,
            Encryption::Simple => {
                let payload_len = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mKCP payload exceeds u16 length",
                    )
                })?;
                let mut bytes = Vec::with_capacity(payload.len() + SIMPLE_OVERHEAD);
                bytes.resize(4, 0);
                bytes.put_u16(payload_len);
                bytes.extend(payload);
                if let Some((head, tail)) = bytes.split_first_chunk_mut::<4>() {
                    let checksum = simple_hash(tail);
                    head.copy_from_slice(&checksum.to_be_bytes());
                    let mut prev = *head;
                    for chunk in tail.chunks_mut(4) {
                        for (dst, prev_byte) in chunk.iter_mut().zip(prev.iter_mut()) {
                            *dst ^= *prev_byte;
                            *prev_byte = *dst;
                        }
                    }
                }
                bytes
            }
            Encryption::Seed(Some(key)) => {
                let mut nonce = [0; NONCE];
                rand::fill(&mut nonce).map_err(io::Error::other)?;
                let mut bytes = Vec::with_capacity(NONCE + payload.len() + TAG);
                bytes.extend_from_slice(&nonce);
                bytes.extend(payload);
                let Some((_, plain_slice)) = bytes.split_at_mut_checked(NONCE) else {
                    return Err(io::Error::other("mKCP nonce prefix missing"));
                };
                let tag = key
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        plain_slice,
                    )
                    .map_err(io::Error::other)?;
                bytes.extend_from_slice(tag.as_ref());
                bytes
            }
            Encryption::Seed(None) => {
                return Err(io::Error::other("mKCP AES-128-GCM key unavailable"));
            }
        };
        let with_header = self.header.wrap(&encrypted)?;
        match &self.salamander {
            Some(salamander) => salamander.obfuscate(&with_header),
            None => Ok(with_header),
        }
    }

    pub fn decode(&self, bytes: &mut [u8]) -> Option<Packet> {
        if !(16 + self.overhead()..=MAX_WIRE).contains(&bytes.len()) {
            return None;
        }
        let after_obfs = match &self.salamander {
            Some(salamander) => salamander.deobfuscate_in_place(bytes)?,
            None => bytes,
        };
        let after_header = self.header.strip_mut(after_obfs)?;
        let plain = match &self.encryption {
            Encryption::Bare => &*after_header,
            Encryption::Simple => {
                let (head, tail) = after_header.split_first_chunk_mut::<4>()?;
                if tail.len() <= 2 {
                    return None;
                }
                let mut prev = *head;
                for chunk in tail.chunks_mut(4) {
                    for (dst, prev_byte) in chunk.iter_mut().zip(prev.iter_mut()) {
                        let cipher_byte = *dst;
                        *dst = cipher_byte ^ *prev_byte;
                        *prev_byte = cipher_byte;
                    }
                }
                if u32::from_be_bytes(*head) != simple_hash(tail) {
                    return None;
                }
                let (len_bytes, payload) = tail.split_first_chunk::<2>()?;
                if usize::from(u16::from_be_bytes(*len_bytes)) != payload.len() {
                    return None;
                }
                payload
            }
            Encryption::Seed(Some(key)) => {
                if after_header.len() <= NONCE + TAG {
                    return None;
                }
                let (nonce, encrypted) = after_header.split_at_mut_checked(NONCE)?;
                key.open_in_place(
                    Nonce::try_assume_unique_for_key(nonce).ok()?,
                    Aad::empty(),
                    encrypted,
                )
                .ok()?
            }
            Encryption::Seed(None) => return None,
        };
        read_packet(plain)
    }
}

fn simple_hash(bytes: &[u8]) -> u32 {
    bytes.iter().fold(2_166_136_261_u32, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(16_777_619)
    })
}

fn read_packet(mut bytes: &[u8]) -> Option<Packet> {
    let conversation = u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?);
    let mut segments = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 16 || bytes.get_u16() != conversation {
            return None;
        }
        let command = bytes.get_u8();
        let option = bytes.get_u8();
        if option > 1 {
            return None;
        }
        let segment = match command {
            0 => {
                if bytes.len() < 13 {
                    return None;
                }
                let window = bytes.get_u32();
                let next = bytes.get_u32();
                let stamp = bytes.get_u32();
                let count = usize::from(bytes.get_u8());
                if count > ACK_LIMIT || bytes.len() < count * 4 {
                    return None;
                }
                SegmentBody::Ack {
                    window,
                    next,
                    stamp,
                    numbers: (0..count).map(|_| bytes.get_u32()).collect(),
                }
            }
            1 => {
                if bytes.len() < 14 {
                    return None;
                }
                let stamp = bytes.get_u32();
                let number = bytes.get_u32();
                let first_unacknowledged = bytes.get_u32();
                let len = usize::from(bytes.get_u16());
                if len == 0 || bytes.len() < len {
                    return None;
                }
                let (payload, rest) = bytes.split_at_checked(len)?;
                bytes = rest;
                SegmentBody::Data {
                    stamp,
                    number,
                    first_unacknowledged,
                    payload: Bytes::copy_from_slice(payload),
                }
            }
            2 | 3 => {
                let first_unacknowledged = bytes.get_u32();
                let next = bytes.get_u32();
                let _peer_rto = bytes.get_u32();
                SegmentBody::Control {
                    command: if command == 2 {
                        Control::Terminate
                    } else {
                        Control::Ping
                    },
                    first_unacknowledged,
                    next,
                }
            }
            _ => return None,
        };
        segments.push(Segment {
            close: option == 1,
            body: segment,
        });
    }
    Some(Packet {
        conversation,
        segments,
    })
}

pub(super) fn data(
    conversation: u16,
    stamp: u32,
    number: u32,
    first_unacknowledged: u32,
    payload: &[u8],
    close: bool,
) -> io::Result<Vec<u8>> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mKCP data payload exceeds u16 length",
        )
    })?;
    let mut bytes = Vec::with_capacity(DATA_HEADER + payload.len());
    bytes.put_u16(conversation);
    bytes.put_u8(1);
    bytes.put_u8(u8::from(close));
    bytes.put_u32(stamp);
    bytes.put_u32(number);
    bytes.put_u32(first_unacknowledged);
    bytes.put_u16(payload_len);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub(super) fn ack(
    conversation: u16,
    window: u32,
    next: u32,
    stamp: u32,
    numbers: &[u32],
    close: bool,
) -> Vec<u8> {
    let bounded = numbers.get(..numbers.len().min(ACK_LIMIT)).unwrap_or_default();
    let count = u8::try_from(bounded.len()).unwrap_or(u8::MAX);
    let mut bytes = Vec::with_capacity(17 + 4 * bounded.len());
    bytes.put_u16(conversation);
    bytes.put_u8(0);
    bytes.put_u8(u8::from(close));
    bytes.put_u32(window);
    bytes.put_u32(next);
    bytes.put_u32(stamp);
    bytes.put_u8(count);
    for &number in bounded {
        bytes.put_u32(number);
    }
    bytes
}

pub(super) fn control(
    conversation: u16,
    command: Control,
    first_unacknowledged: u32,
    next: u32,
    rto_ms: u32,
    close: bool,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(16);
    bytes.put_u16(conversation);
    bytes.put_u8(command as u8);
    bytes.put_u8(u8::from(close));
    bytes.put_u32(first_unacknowledged);
    bytes.put_u32(next);
    bytes.put_u32(rto_ms);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::parse_native_config_json;

    #[test]
    fn segments_have_the_upstream_big_endian_layout() {
        let sample = [
            0x12, 0x34, 1, 0, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 0, 0, 2, 0x61, 0x62,
        ];
        assert_eq!(data(0x1234, 7, 3, 0, b"ab", false).unwrap(), sample);
        let payload = read_packet(&sample).unwrap();
        assert_eq!(payload.conversation, 0x1234);
        assert!(payload.starts_stream());
        let mut multi = ack(0x1234, 0x100, 7, 9, &[7, 8], true);
        multi.extend_from_slice(&sample);
        multi.extend(control(0x1234, Control::Ping, 0, 8, 100, true));
        multi.extend(control(0x1234, Control::Terminate, 0, 8, 100, false));
        assert_eq!(
            read_packet(&multi)
                .unwrap()
                .into_segments()
                .map(|segment| segment.close)
                .collect::<Vec<_>>(),
            [true, false, true, false]
        );
        multi.pop();
        assert!(read_packet(&multi).is_none());
    }

    #[test]
    fn legacy_detects_corruption_and_seed_mismatch() {
        let simple = Codec::simple();
        let mut encoded = simple
            .seal(data(17, 8, 0, 0, b"simple", false).unwrap())
            .unwrap();
        assert_eq!(
            simple.decode(&mut encoded.clone()).unwrap().conversation,
            17
        );
        encoded[10] ^= 1;
        assert!(simple.decode(&mut encoded).is_none());

        let keyed = |seed: &str| {
            let config = parse_native_config_json(&format!(
                r#"{{
                    "general":{{"schema":{{"major":1,"minor":0}}}},
                    "inbound":[{{"tag":"socks-in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}}}}],
                    "outbound":[{{
                        "tag":"mkcp-out",
                        "protocol":"vless",
                        "server":{{"address":"127.0.0.1","port":26302}},
                        "settings":{{"uuid":"00000000-0000-0000-0000-000000000001"}},
                        "transport":{{"type":"mkcp","settings":{{"seed":"{seed}"}}}}
                    }}],
                    "route":{{"final":"mkcp-out"}}
                }}"#
            ))
            .unwrap();
            Codec::from_plan(config.outbounds()[0].stream().unwrap().mkcp().unwrap())
        };
        let codec = keyed("test-a");
        let other = keyed("test-b");
        let mut encoded = codec
            .seal(data(19, 9, 0, 0, b"seeded", true).unwrap())
            .unwrap();
        assert!(other.decode(&mut encoded.clone()).is_none());
        assert_eq!(codec.decode(&mut encoded).unwrap().conversation, 19);
    }
}
