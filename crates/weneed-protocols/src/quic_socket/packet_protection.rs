// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Optional `V2Ray` QUIC packet envelope. Session protocols use QUIC packets directly.

use aws_lc_rs::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::io;
use std::sync::Arc;
use weneed_config_adapter::{QuicPacketSecurity, QuicPlan};

const NONCE_LENGTH: usize = 12;
const ENVELOPE_OVERHEAD: usize = NONCE_LENGTH + 16;
pub(super) const MAX_PROTECTED_DATAGRAM: usize = 2048;

#[derive(Clone, Debug)]
enum PacketCipher {
    None,
    Key(Arc<LessSafeKey>),
    InvalidConfig,
}

#[derive(Clone, Debug)]
pub struct PacketProtection {
    cipher: PacketCipher,
    header: weneed_stream_transport::udp_fake_header::UdpFakeHeaderCodec,
}

impl PacketProtection {
    pub(crate) const fn unwrapped() -> Self {
        Self {
            cipher: PacketCipher::None,
            header: weneed_stream_transport::udp_fake_header::UdpFakeHeaderCodec::None,
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        !matches!(self.cipher, PacketCipher::None) || self.header.is_enabled()
    }

    pub(crate) const fn is_valid(&self) -> bool {
        !matches!(self.cipher, PacketCipher::InvalidConfig)
    }

    #[must_use]
    pub fn new(plan: &QuicPlan) -> Self {
        let header = weneed_stream_transport::udp_fake_header::UdpFakeHeaderCodec::from_plan(plan.header());
        let algorithm = match plan.security() {
            QuicPacketSecurity::None => {
                return Self {
                    cipher: PacketCipher::None,
                    header,
                };
            }
            QuicPacketSecurity::Aes128Gcm => &AES_128_GCM,
            QuicPacketSecurity::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let Some(raw_key) = plan.key() else {
            return Self {
                cipher: PacketCipher::InvalidConfig,
                header,
            };
        };
        let mut hash = DigestContext::new(&SHA256);
        hash.update(raw_key.as_bytes());
        hash.update(b"v2ray-quic-salt");
        let hash = hash.finish();
        let cipher = hash
            .as_ref()
            .get(..algorithm.key_len())
            .and_then(|key_bytes| UnboundKey::new(algorithm, key_bytes).ok())
            .map_or(PacketCipher::InvalidConfig, |key| {
                PacketCipher::Key(Arc::new(LessSafeKey::new(key)))
            });
        Self { cipher, header }
    }

    pub(super) fn seal_packet(&self, contents: &[u8]) -> io::Result<Vec<u8>> {
        if matches!(self.cipher, PacketCipher::InvalidConfig) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid QUIC packet protection key",
            ));
        }
        let header_len = self.header.overhead();

        let aead_overhead = match &self.cipher {
            PacketCipher::Key(_) => ENVELOPE_OVERHEAD,
            PacketCipher::None | PacketCipher::InvalidConfig => 0,
        };
        let mut packet = Vec::with_capacity(header_len + contents.len() + aead_overhead);
        if header_len > 0 {
            packet.resize(header_len, 0);
            let header_buf = packet.get_mut(..header_len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "QUIC header buffer too short")
            })?;
            self.header.write_into(header_buf)?;
        }
        if let PacketCipher::Key(key) = &self.cipher {
            let mut nonce = [0; NONCE_LENGTH];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| io::Error::other("QUIC packet nonce"))?;
            packet.extend_from_slice(&nonce);
            let plaintext_start = header_len + NONCE_LENGTH;
            packet.extend_from_slice(contents);
            let plaintext = packet.get_mut(plaintext_start..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "QUIC packet buffer mismatch")
            })?;
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    plaintext,
                )
                .map_err(|_| io::Error::other("QUIC packet sealing"))?;
            packet.extend_from_slice(tag.as_ref());
        } else {
            packet.extend_from_slice(contents);
        }
        Ok(packet)
    }

    pub(super) fn open_packet<'a>(&self, datagram: &'a mut [u8]) -> Option<&'a [u8]> {
        if matches!(self.cipher, PacketCipher::InvalidConfig) {
            return None;
        }
        let body = self.header.strip_mut(datagram)?;

        let key = match &self.cipher {
            PacketCipher::Key(key) => key,
            PacketCipher::None => return (!body.is_empty()).then_some(&*body),
            PacketCipher::InvalidConfig => return None,
        };
        if body.len() <= ENVELOPE_OVERHEAD {
            return None;
        }
        let (nonce, ciphertext) = body.split_at_mut_checked(NONCE_LENGTH)?;
        key.open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::empty(),
            ciphertext,
        )
        .ok()
        .map(|plain| &*plain)
    }
}
