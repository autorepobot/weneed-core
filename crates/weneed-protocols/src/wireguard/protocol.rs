// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! WireGuard `Noise_IKpsk2`, cookie reply, anti-replay, Cloudflare WARP `reserved`,
//! and AmneziaWG v1.0-v3.1 framing state machines plus an in-memory packet channel.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroize;

use super::crypto::{
    Tai64nClock, WgCryptoError, WgSecretKey, blake2s_256, blake2s_256_two, blake2s_mac_128,
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, chacha20_xor_at_offset,
    constant_time_eq, constant_time_is_zero, fill_random, kdf1, kdf2, kdf3, sample_u64_inclusive,
    validate_x25519_public_key, xchacha20_poly1305_open, xchacha20_poly1305_seal,
};

pub const WG_NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const WG_LABEL_MAC1: &[u8] = b"mac1----";
pub const WG_LABEL_COOKIE: &[u8] = b"cookie--";

pub const MSG_TYPE_INITIATION: u32 = 1;
pub const MSG_TYPE_RESPONSE: u32 = 2;
pub const MSG_TYPE_COOKIE_REPLY: u32 = 3;
pub const MSG_TYPE_TRANSPORT: u32 = 4;

pub const MESSAGE_INITIATION_SIZE: usize = 148;
pub const MESSAGE_RESPONSE_SIZE: usize = 92;
pub const MESSAGE_COOKIE_REPLY_SIZE: usize = 64;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
pub const AEAD_TAG_SIZE: usize = 16;
pub const MESSAGE_KEEPALIVE_SIZE: usize = MESSAGE_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE;

pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);
pub const DEFAULT_REKEY_AFTER_SECS: u64 = 120;
pub const DEFAULT_REKEY_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_REJECT_AFTER_SECS: u64 = 180;
pub const DEFAULT_KEEPALIVE_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 18;
pub const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);
pub const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
pub const PADDING_MULTIPLE: usize = 16;
pub const INITIAL_AWG_UDP_WINDOW: usize = 1488;

/// Inclusive `[min, max]` integer range supporting either scalar equality or bounded CSPRNG sampling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InclusiveRange {
    pub min: u64,
    pub max: u64,
}

impl InclusiveRange {
    #[must_use]
    pub const fn single(val: u64) -> Self {
        Self { min: val, max: val }
    }

    #[must_use]
    pub const fn range(min: u64, max: u64) -> Self {
        if min <= max {
            Self { min, max }
        } else {
            Self { min: max, max: min }
        }
    }

    #[must_use]
    pub const fn is_fixed(&self, val: u64) -> bool {
        self.min == val && self.max == val
    }

    #[must_use]
    pub fn sample(&self) -> u64 {
        if self.min >= self.max {
            return self.min;
        }
        sample_u64_inclusive(self.min, self.max).unwrap_or(self.min)
    }

    #[must_use]
    pub const fn contains(&self, val: u64) -> bool {
        val >= self.min && val <= self.max
    }
}

/// Parsed CPS signature packet primitive (`I1`–`I5` in AmneziaWG v1.5+).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CpsToken {
    StaticBytes(Vec<u8>),
    RandomBytes(usize),
    RandomDigits(usize),
    RandomChars(usize),
    UnixTimestampBE,
}

/// One parsed AmneziaWG CPS signature packet (`I1`..=`I5`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SignaturePacketSpec {
    pub tokens: Vec<CpsToken>,
}

impl SignaturePacketSpec {
    /// Generates wire bytes for one CPS signature packet using CSPRNG & current UNIX timestamp.
    pub fn generate(&self) -> Result<Vec<u8>, WgCryptoError> {
        let mut out = Vec::with_capacity(self.wire_len());
        for token in &self.tokens {
            match token {
                CpsToken::StaticBytes(bytes) => out.extend_from_slice(bytes),
                CpsToken::RandomBytes(n) => {
                    let start = out.len();
                    out.resize(start + *n, 0);
                    if let Some(slot) = out.get_mut(start..) {
                        fill_random(slot)?;
                    }
                }
                CpsToken::RandomDigits(n) => {
                    for _ in 0..*n {
                        let d = u8::try_from(sample_u64_inclusive(0, 9)?).unwrap_or(0);
                        out.push(b'0' + d);
                    }
                }
                CpsToken::RandomChars(n) => {
                    const CHARS: &[u8; 52] =
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
                    for _ in 0..*n {
                        let idx = usize::try_from(sample_u64_inclusive(0, 51)?).unwrap_or(0);
                        if let Some(&ch) = CHARS.get(idx) {
                            out.push(ch);
                        }
                    }
                }
                CpsToken::UnixTimestampBE => {
                    let secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let secs_u32 = u32::try_from(secs).unwrap_or(u32::MAX);
                    out.extend_from_slice(&secs_u32.to_be_bytes());
                }
            }
        }
        Ok(out)
    }

    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.tokens
            .iter()
            .map(|t| match t {
                CpsToken::StaticBytes(b) => b.len(),
                CpsToken::RandomBytes(n)
                | CpsToken::RandomDigits(n)
                | CpsToken::RandomChars(n) => *n,
                CpsToken::UnixTimestampBE => 4,
            })
            .sum()
    }
}

/// AmneziaWG v1.0–v3.1 wire obfuscation and timing profile.
#[derive(Clone)]
pub struct AmneziaWireConfig {
    pub junk_count: u16,
    pub junk_min_bytes: u16,
    pub junk_max_bytes: u16,
    pub s1_init_padding: u16,
    pub s2_response_padding: u16,
    pub s3_cookie_padding: u16,
    pub s4_transport_padding: u16,
    pub h1_init: InclusiveRange,
    pub h2_response: InclusiveRange,
    pub h3_cookie: InclusiveRange,
    pub h4_transport: InclusiveRange,
    pub signature_packets: Vec<SignaturePacketSpec>,
    pub header_protection_key: Option<[u8; 32]>,
    pub content_padding_bytes: Option<InclusiveRange>,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    pub rekey_after_secs: InclusiveRange,
    pub rekey_timeout_secs: InclusiveRange,
    pub reject_after_secs: InclusiveRange,
    pub keepalive_timeout_secs: InclusiveRange,
    pub max_handshake_attempts: InclusiveRange,
}

impl Zeroize for AmneziaWireConfig {
    fn zeroize(&mut self) {
        self.junk_count.zeroize();
        self.junk_min_bytes.zeroize();
        self.junk_max_bytes.zeroize();
        self.s1_init_padding.zeroize();
        self.s2_response_padding.zeroize();
        self.s3_cookie_padding.zeroize();
        self.s4_transport_padding.zeroize();
        if let Some(ref mut hpk) = self.header_protection_key {
            hpk.zeroize();
        }
        self.header_protection_key = None;
        self.random_trailers = false;
        self.disable_cookies = false;
    }
}

impl Drop for AmneziaWireConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for AmneziaWireConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmneziaWireConfig")
            .field("junk_count", &self.junk_count)
            .field("s1", &self.s1_init_padding)
            .field("s2", &self.s2_response_padding)
            .field("s3", &self.s3_cookie_padding)
            .field("s4", &self.s4_transport_padding)
            .field(
                "has_header_protection_key",
                &self.header_protection_key.is_some(),
            )
            .field("random_trailers", &self.random_trailers)
            .field("disable_cookies", &self.disable_cookies)
            .finish_non_exhaustive()
    }
}

impl Default for AmneziaWireConfig {
    fn default() -> Self {
        Self {
            junk_count: 0,
            junk_min_bytes: 0,
            junk_max_bytes: 0,
            s1_init_padding: 0,
            s2_response_padding: 0,
            s3_cookie_padding: 0,
            s4_transport_padding: 0,
            h1_init: InclusiveRange::single(u64::from(MSG_TYPE_INITIATION)),
            h2_response: InclusiveRange::single(u64::from(MSG_TYPE_RESPONSE)),
            h3_cookie: InclusiveRange::single(u64::from(MSG_TYPE_COOKIE_REPLY)),
            h4_transport: InclusiveRange::single(u64::from(MSG_TYPE_TRANSPORT)),
            signature_packets: Vec::new(),
            header_protection_key: None,
            content_padding_bytes: None,
            random_trailers: false,
            disable_cookies: false,
            rekey_after_secs: InclusiveRange::single(DEFAULT_REKEY_AFTER_SECS),
            rekey_timeout_secs: InclusiveRange::single(DEFAULT_REKEY_TIMEOUT_SECS),
            reject_after_secs: InclusiveRange::single(DEFAULT_REJECT_AFTER_SECS),
            keepalive_timeout_secs: InclusiveRange::single(DEFAULT_KEEPALIVE_TIMEOUT_SECS),
            max_handshake_attempts: InclusiveRange::single(u64::from(
                DEFAULT_MAX_HANDSHAKE_ATTEMPTS,
            )),
        }
    }
}

impl AmneziaWireConfig {
    /// Returns `true` when any server-shared header/padding/HPK/trailer option alters wire headers.
    #[must_use]
    pub const fn modifies_wire_headers(&self) -> bool {
        self.s1_init_padding > 0
            || self.s2_response_padding > 0
            || self.s3_cookie_padding > 0
            || self.s4_transport_padding > 0
            || !self.h1_init.is_fixed(MSG_TYPE_INITIATION as u64)
            || !self.h2_response.is_fixed(MSG_TYPE_RESPONSE as u64)
            || !self.h3_cookie.is_fixed(MSG_TYPE_COOKIE_REPLY as u64)
            || !self.h4_transport.is_fixed(MSG_TYPE_TRANSPORT as u64)
            || self.header_protection_key.is_some()
            || self.random_trailers
    }

    #[inline]
    fn sample_header_u32(&self, kind: u32) -> u32 {
        let val = match kind {
            MSG_TYPE_INITIATION => self.h1_init.sample(),
            MSG_TYPE_RESPONSE => self.h2_response.sample(),
            MSG_TYPE_COOKIE_REPLY => self.h3_cookie.sample(),
            _ => self.h4_transport.sample(),
        };
        u32::try_from(val).unwrap_or(kind)
    }

    #[inline]
    const fn padding_for(&self, kind: u32) -> usize {
        match kind {
            MSG_TYPE_INITIATION => self.s1_init_padding as usize,
            MSG_TYPE_RESPONSE => self.s2_response_padding as usize,
            MSG_TYPE_COOKIE_REPLY => self.s3_cookie_padding as usize,
            _ => self.s4_transport_padding as usize,
        }
    }
}

/// 2048-bit RFC 6479 sliding anti-replay window.
#[derive(Clone, Debug)]
pub struct AntiReplayWindow {
    last: u64,
    ring: [u64; 32],
}

impl Default for AntiReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiReplayWindow {
    const WINDOW_SIZE: u64 = 2048;
    const RING_WORDS: usize = 32;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            last: 0,
            ring: [0; Self::RING_WORDS],
        }
    }

    /// Checks whether `counter` is acceptable prior to AEAD decryption (read-only).
    #[must_use]
    pub const fn accepts_before_auth(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word_idx = ((counter >> 6) as usize) & (Self::RING_WORDS - 1);
        let bit_idx = counter & 63;
        if let Some((_, [word, ..])) = self.ring.split_at_checked(word_idx) {
            (*word & (1u64 << bit_idx)) == 0
        } else {
            false
        }
    }

    /// Commits `counter` after AEAD authentication succeeded.
    pub fn commit_after_auth(&mut self, counter: u64) {
        if counter >= REJECT_AFTER_MESSAGES {
            return;
        }
        if counter > self.last {
            let from = self.last.saturating_sub(Self::WINDOW_SIZE - 1);
            let until = counter.saturating_sub(Self::WINDOW_SIZE - 1);
            let span = until.saturating_sub(from);
            if span >= Self::WINDOW_SIZE {
                self.ring = [0; Self::RING_WORDS];
            } else {
                for x in from..until {
                    let word_idx = usize::try_from((x >> 6) & 31).unwrap_or(0);
                    let bit_idx = x & 63;
                    if let Some(slot) = self.ring.get_mut(word_idx) {
                        *slot &= !(1_u64 << bit_idx);
                    }
                }
            }
            self.last = counter;
        }
        let diff = self.last - counter;
        if diff < Self::WINDOW_SIZE {
            let word_idx = ((counter >> 6) as usize) & (Self::RING_WORDS - 1);
            let bit_idx = counter & 63;
            if let Some(slot) = self.ring.get_mut(word_idx) {
                *slot |= 1u64 << bit_idx;
            }
        }
    }
}

#[derive(Clone)]
pub struct NoiseKeypair {
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub send_nonce: u64,
    pub local_index: u32,
    pub remote_index: u32,
    pub is_initiator: bool,
    pub created_at: Instant,
    pub reject_after: Duration,
    pub rekey_after: Duration,
    pub replay: AntiReplayWindow,
    pub first_packet_received: bool,
}

impl Zeroize for NoiseKeypair {
    fn zeroize(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.send_nonce.zeroize();
        self.local_index.zeroize();
        self.remote_index.zeroize();
    }
}

impl Drop for NoiseKeypair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for NoiseKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseKeypair")
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("is_initiator", &self.is_initiator)
            .field("send_nonce", &self.send_nonce)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HandshakePhase {
    #[default]
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
    ResponseCreated,
    ResponseConsumed,
}

#[derive(Clone)]
pub struct PeerHandshakeState {
    pub phase: HandshakePhase,
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
    pub local_ephemeral: Option<WgSecretKey>,
    pub remote_ephemeral: [u8; 32],
    pub remote_static: [u8; 32],
    pub precomputed_static_static: [u8; 32],
    pub preshared_key: [u8; 32],
    pub local_index: u32,
    pub remote_index: u32,
    pub last_timestamp: [u8; 12],
    pub last_initiation_consumed: Option<Instant>,
    pub last_initiation_sent: Option<Instant>,
}

impl Zeroize for PeerHandshakeState {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        self.hash.zeroize();
        self.local_ephemeral = None;
        self.remote_ephemeral.zeroize();
        self.remote_static.zeroize();
        self.precomputed_static_static.zeroize();
        self.preshared_key.zeroize();
        self.local_index.zeroize();
        self.remote_index.zeroize();
        self.last_timestamp.zeroize();
    }
}

impl Drop for PeerHandshakeState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for PeerHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerHandshakeState")
            .field("phase", &self.phase)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct CookieChecker {
    mac1_key: [u8; 32],
    encryption_key: [u8; 32],
    secret: [u8; 32],
    secret_set: Option<Instant>,
}

impl Zeroize for CookieChecker {
    fn zeroize(&mut self) {
        self.mac1_key.zeroize();
        self.encryption_key.zeroize();
        self.secret.zeroize();
    }
}

impl Drop for CookieChecker {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CookieChecker {
    #[must_use]
    pub fn new(local_public: &[u8; 32]) -> Self {
        Self {
            mac1_key: blake2s_256_two(WG_LABEL_MAC1, local_public),
            encryption_key: blake2s_256_two(WG_LABEL_COOKIE, local_public),
            secret: [0; 32],
            secret_set: None,
        }
    }

    #[must_use]
    pub fn check_mac1(&self, msg: &[u8]) -> bool {
        let Some(smac2) = msg.len().checked_sub(16) else {
            return false;
        };
        let Some(smac1) = smac2.checked_sub(16) else {
            return false;
        };
        let (Some(prefix), Some(mac1_slice)) = (msg.get(..smac1), msg.get(smac1..smac2)) else {
            return false;
        };
        let expected = blake2s_mac_128(&self.mac1_key, prefix);
        constant_time_eq(&expected, mac1_slice)
    }

    #[must_use]
    pub fn check_mac2(&self, msg: &[u8], src_addr_bytes: &[u8]) -> bool {
        if msg.len() < 32 {
            return false;
        }
        let Some(set_at) = self.secret_set else {
            return false;
        };
        if set_at.elapsed() > COOKIE_REFRESH_TIME {
            return false;
        }
        let Some(smac2) = msg.len().checked_sub(16) else {
            return false;
        };
        let Some((prefix, mac2_slice)) = msg.split_at_checked(smac2) else {
            return false;
        };
        let cookie = blake2s_mac_128(&self.secret, src_addr_bytes);
        let expected = blake2s_mac_128(&cookie, prefix);
        constant_time_eq(&expected, mac2_slice)
    }

    /// Creates an unpadded 64-byte `MessageCookieReply` wire packet (`H3` applied by caller).
    pub fn create_reply(
        &mut self,
        msg: &[u8],
        receiver_index: u32,
        src_addr_bytes: &[u8],
        h3_type: u32,
    ) -> Result<[u8; MESSAGE_COOKIE_REPLY_SIZE], WgCryptoError> {
        let Some(smac2) = msg.len().checked_sub(16) else {
            return Err(WgCryptoError::InvalidInput);
        };
        let Some(smac1) = smac2.checked_sub(16) else {
            return Err(WgCryptoError::InvalidInput);
        };
        let Some(mac1_slice) = msg.get(smac1..smac2) else {
            return Err(WgCryptoError::InvalidInput);
        };
        if self
            .secret_set
            .is_none_or(|t| t.elapsed() > COOKIE_REFRESH_TIME)
        {
            fill_random(&mut self.secret)?;
            self.secret_set = Some(Instant::now());
        }
        let cookie = blake2s_mac_128(&self.secret, src_addr_bytes);

        let mut nonce24 = [0u8; 24];
        fill_random(&mut nonce24)?;
        let encrypted_cookie =
            xchacha20_poly1305_seal(&self.encryption_key, &nonce24, mac1_slice, &cookie)?;
        debug_assert_eq!(encrypted_cookie.len(), 32);

        let mut out = [0u8; MESSAGE_COOKIE_REPLY_SIZE];
        out[0..4].copy_from_slice(&h3_type.to_le_bytes());
        out[4..8].copy_from_slice(&receiver_index.to_le_bytes());
        out[8..32].copy_from_slice(&nonce24);
        out[32..64].copy_from_slice(&encrypted_cookie);
        Ok(out)
    }
}

#[derive(Clone)]
pub struct CookieGenerator {
    mac1_key: [u8; 32],
    encryption_key: [u8; 32],
    cookie: [u8; 16],
    cookie_set: Option<Instant>,
    has_last_mac1: bool,
    last_mac1: [u8; 16],
}

impl Zeroize for CookieGenerator {
    fn zeroize(&mut self) {
        self.mac1_key.zeroize();
        self.encryption_key.zeroize();
        self.cookie.zeroize();
        self.last_mac1.zeroize();
    }
}

impl Drop for CookieGenerator {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CookieGenerator {
    #[must_use]
    pub fn new(remote_public: &[u8; 32]) -> Self {
        Self {
            mac1_key: blake2s_256_two(WG_LABEL_MAC1, remote_public),
            encryption_key: blake2s_256_two(WG_LABEL_COOKIE, remote_public),
            cookie: [0; 16],
            cookie_set: None,
            has_last_mac1: false,
            last_mac1: [0; 16],
        }
    }

    pub fn add_macs(&mut self, msg: &mut [u8]) {
        let Some(smac2) = msg.len().checked_sub(16) else {
            return;
        };
        let Some(smac1) = smac2.checked_sub(16) else {
            return;
        };
        let Some((before_mac2, mac2_slot)) = msg.split_at_mut_checked(smac2) else {
            return;
        };
        let Some((prefix, mac1_slot)) = before_mac2.split_at_mut_checked(smac1) else {
            return;
        };
        let mac1 = blake2s_mac_128(&self.mac1_key, prefix);
        mac1_slot.copy_from_slice(&mac1);
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;

        if self
            .cookie_set
            .is_some_and(|t| t.elapsed() <= COOKIE_REFRESH_TIME)
        {
            let mac2 = blake2s_mac_128(&self.cookie, before_mac2);
            mac2_slot.copy_from_slice(&mac2);
        } else {
            mac2_slot.fill(0);
        }
    }

    pub fn consume_reply(&mut self, reply: &[u8; MESSAGE_COOKIE_REPLY_SIZE]) -> bool {
        if !self.has_last_mac1 {
            return false;
        }
        let Some(&nonce24) = reply.get(8..32).and_then(|s| s.first_chunk::<24>()) else {
            return false;
        };
        let Some(ct) = reply.get(32..64) else {
            return false;
        };
        let Ok(pt) =
            xchacha20_poly1305_open(&self.encryption_key, &nonce24, &self.last_mac1, ct)
        else {
            return false;
        };
        if pt.len() != 16 {
            return false;
        }
        self.cookie.copy_from_slice(&pt);
        self.cookie_set = Some(Instant::now());
        true
    }
}

/// Complete WireGuard/WARP/AWG protocol state for one peer on an endpoint.
pub struct WgPeerProtocol {
    pub peer_id: u32,
    pub remote_public: [u8; 32],
    pub reserved: [u8; 3],
    pub udp_window: usize,
    pub handshake: PeerHandshakeState,
    pub cookies: CookieGenerator,
    pub current: Option<NoiseKeypair>,
    pub previous: Option<NoiseKeypair>,
    pub next: Option<NoiseKeypair>,
}

impl fmt::Debug for WgPeerProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgPeerProtocol")
            .field("peer_id", &self.peer_id)
            .field("udp_window", &self.udp_window)
            .field("has_current", &self.current.is_some())
            .finish_non_exhaustive()
    }
}

impl WgPeerProtocol {
    pub fn new(
        peer_id: u32,
        local_static: &WgSecretKey,
        remote_public: [u8; 32],
        preshared_key: [u8; 32],
        reserved: [u8; 3],
    ) -> Result<Self, WgCryptoError> {
        let ss = local_static.agree(&remote_public)?;
        Ok(Self {
            peer_id,
            remote_public,
            reserved,
            udp_window: INITIAL_AWG_UDP_WINDOW,
            handshake: PeerHandshakeState {
                phase: HandshakePhase::Zeroed,
                chain_key: [0; 32],
                hash: [0; 32],
                local_ephemeral: None,
                remote_ephemeral: [0; 32],
                remote_static: remote_public,
                precomputed_static_static: ss.0,
                preshared_key,
                local_index: 0,
                remote_index: 0,
                last_timestamp: [0; 12],
                last_initiation_consumed: None,
                last_initiation_sent: None,
            },
            cookies: CookieGenerator::new(&remote_public),
            current: None,
            previous: None,
            next: None,
        })
    }

    /// Recomputes `precomputed_static_static` when local key rotates; preserves identity otherwise.
    pub fn update_static_keys(
        &mut self,
        local_static: &WgSecretKey,
        preshared_key: [u8; 32],
        reserved: [u8; 3],
    ) -> Result<(), WgCryptoError> {
        let ss = local_static.agree(&self.remote_public)?;
        self.handshake.precomputed_static_static = ss.0;
        self.handshake.preshared_key = preshared_key;
        self.reserved = reserved;
        Ok(())
    }

    /// Immediately destroys all active Noise session keys and resets handshake state (peer revocation).
    pub fn revoke_sessions(&mut self) -> Vec<u32> {
        let mut released_indices = Vec::new();
        if self.handshake.local_index != 0 {
            released_indices.push(self.handshake.local_index);
        }
        if let Some(kp) = self.current.take() {
            released_indices.push(kp.local_index);
        }
        if let Some(kp) = self.previous.take() {
            released_indices.push(kp.local_index);
        }
        if let Some(kp) = self.next.take() {
            released_indices.push(kp.local_index);
        }
        self.handshake.phase = HandshakePhase::Zeroed;
        self.handshake.chain_key.zeroize();
        self.handshake.hash.zeroize();
        self.handshake.local_ephemeral = None;
        self.handshake.remote_ephemeral.zeroize();
        self.handshake.local_index = 0;
        self.handshake.remote_index = 0;
        released_indices
    }

    /// Promotes `next` -> `current` when receiving the first authenticated packet from responder.
    pub fn received_with_keypair(&mut self, keypair_local_index: u32) -> bool {
        if self
            .current
            .as_ref()
            .is_some_and(|kp| kp.local_index == keypair_local_index)
        {
            return false;
        }
        if self
            .next
            .as_ref()
            .is_some_and(|kp| kp.local_index == keypair_local_index)
        {
            let promoted = self.next.take();
            if let Some(old_curr) = self.current.take() {
                self.previous = Some(old_curr);
            }
            self.current = promoted;
            return true;
        }
        false
    }
}

/// Decoded inbound control or data message before symmetric payload handling.
#[derive(Debug)]
pub enum DecodedPacket {
    Initiation {
        wire_without_pad_and_trailer: [u8; MESSAGE_INITIATION_SIZE],
    },
    Response {
        wire_without_pad_and_trailer: [u8; MESSAGE_RESPONSE_SIZE],
    },
    CookieReply {
        wire_without_pad_and_trailer: [u8; MESSAGE_COOKIE_REPLY_SIZE],
    },
    Transport {
        receiver_index: u32,
        counter: u64,
        ciphertext: Vec<u8>,
        total_padded_or_decrypted_len: usize,
    },
    JunkOrUnknown,
}

#[inline]
#[must_use]
pub fn initial_chain_key() -> [u8; 32] {
    blake2s_256(WG_NOISE_CONSTRUCTION)
}

#[inline]
#[must_use]
pub fn initial_hash(ck: &[u8; 32]) -> [u8; 32] {
    blake2s_256_two(ck, WG_IDENTIFIER)
}

/// Builds complete Initiation wire datagram(s): optional `signaturePackets`, `junk`, then Initiation.
pub fn build_initiation_datagrams(
    local_static: &WgSecretKey,
    local_public: &[u8; 32],
    peer: &mut WgPeerProtocol,
    new_local_index: u32,
    tai64n: &Tai64nClock,
    amnezia: &AmneziaWireConfig,
) -> Result<Vec<Vec<u8>>, WgCryptoError> {
    let mut packets = Vec::new();
    for spec in &amnezia.signature_packets {
        packets.push(spec.generate()?);
    }
    for _ in 0..amnezia.junk_count {
        let len = usize::try_from(sample_u64_inclusive(
            u64::from(amnezia.junk_min_bytes),
            u64::from(amnezia.junk_max_bytes),
        )?)
        .unwrap_or(0);
        let mut junk = vec![0u8; len];
        fill_random(&mut junk)?;
        packets.push(junk);
    }

    let ck0 = initial_chain_key();
    let mut hash = initial_hash(&ck0);
    let mut chain_key = ck0;

    hash = blake2s_256_two(&hash, &peer.remote_public);
    let eph = WgSecretKey::generate()?;
    let eph_pub = eph.public_key()?;
    chain_key = kdf1(&chain_key, &eph_pub);
    hash = blake2s_256_two(&hash, &eph_pub);

    let ss_er = eph.agree(&peer.remote_public)?;
    let (next_ck, aead_key) = kdf2(&chain_key, &ss_er.0);
    chain_key = next_ck;

    let mut enc_static = Vec::with_capacity(48);
    enc_static.extend_from_slice(local_public);
    chacha20_poly1305_seal_in_place(&aead_key, 0, &hash, &mut enc_static)?;
    hash = blake2s_256_two(&hash, &enc_static);

    if constant_time_is_zero(&peer.handshake.precomputed_static_static) {
        return Err(WgCryptoError::InvalidPrivateKey);
    }
    let (next_ck2, aead_key2) = kdf2(&chain_key, &peer.handshake.precomputed_static_static);
    chain_key = next_ck2;

    let ts = tai64n.now();
    let mut enc_ts = Vec::with_capacity(28);
    enc_ts.extend_from_slice(&ts);
    chacha20_poly1305_seal_in_place(&aead_key2, 0, &hash, &mut enc_ts)?;
    hash = blake2s_256_two(&hash, &enc_ts);

    let mut raw = [0u8; MESSAGE_INITIATION_SIZE];
    let h1 = amnezia.sample_header_u32(MSG_TYPE_INITIATION);
    raw[0..4].copy_from_slice(&h1.to_le_bytes());
    raw[4..8].copy_from_slice(&new_local_index.to_le_bytes());
    raw[8..40].copy_from_slice(&eph_pub);
    raw[40..88].copy_from_slice(&enc_static);
    raw[88..116].copy_from_slice(&enc_ts);
    peer.cookies.add_macs(&mut raw);

    peer.handshake.chain_key = chain_key;
    peer.handshake.hash = hash;
    peer.handshake.local_ephemeral = Some(eph);
    peer.handshake.local_index = new_local_index;
    peer.handshake.last_initiation_sent = Some(Instant::now());
    peer.handshake.phase = HandshakePhase::InitiationCreated;

    let _ = local_static;
    let wire = wrap_control_message(&raw, MSG_TYPE_INITIATION, peer.reserved, peer.udp_window, amnezia)?;
    packets.push(wire);
    Ok(packets)
}

/// Temporary responder state derived from a verified inbound `Initiation` (`Type 1`).
/// Kept separate from `PeerHandshakeState` so responding to a peer's initiation never
/// clobbers a concurrent local initiator handshake (`InitiationCreated`) in flight.
pub struct ConsumedInitiation {
    chain_key: [u8; 32],
    hash: [u8; 32],
    remote_index: u32,
    remote_ephemeral: [u8; 32],
}

impl Drop for ConsumedInitiation {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.hash.zeroize();
        self.remote_ephemeral.zeroize();
    }
}

/// Peer-independent initiation state recovered before the remote public key can
/// be used to select a peer.
pub struct InitiationPreflight {
    chain_key: [u8; 32],
    hash: [u8; 32],
    remote_ephemeral: [u8; 32],
    remote_public: [u8; 32],
    remote_index: u32,
    timestamp_ciphertext: [u8; 28],
}

impl InitiationPreflight {
    #[must_use]
    pub fn remote_public(&self) -> &[u8; 32] {
        &self.remote_public
    }

    /// Completes an initiation against the selected peer without overwriting
    /// any concurrent local initiator handshake state.
    #[must_use]
    pub fn consume(
        self,
        peer: &mut WgPeerProtocol,
        disable_cookies: bool,
    ) -> Option<ConsumedInitiation> {
        if !constant_time_eq(&peer.remote_public, &self.remote_public) {
            return None;
        }
        let mut chain_key = self.chain_key;
        let mut hash = self.hash;
        if constant_time_is_zero(&peer.handshake.precomputed_static_static) {
            return None;
        }
        let (next_ck2, mut key2) = kdf2(&chain_key, &peer.handshake.precomputed_static_static);
        chain_key = next_ck2;

        let mut ts_ct = self.timestamp_ciphertext;
        let ts_slice = chacha20_poly1305_open_in_place(&key2, 0, &hash, &mut ts_ct).ok()?;
        key2.zeroize();
        let ts: [u8; 12] = ts_slice.try_into().ok()?;
        hash = blake2s_256_two(&hash, &self.timestamp_ciphertext);

        if ts <= peer.handshake.last_timestamp {
            return None;
        }
        if !disable_cookies
            && peer
                .handshake
                .last_initiation_consumed
                .is_some_and(|t| t.elapsed() <= HANDSHAKE_INITIATION_RATE)
        {
            return None;
        }
        peer.handshake.last_timestamp = ts;
        peer.handshake.last_initiation_consumed = Some(Instant::now());

        Some(ConsumedInitiation {
            chain_key,
            hash,
            remote_index: self.remote_index,
            remote_ephemeral: self.remote_ephemeral,
        })
    }
}

impl Drop for InitiationPreflight {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.hash.zeroize();
        self.remote_ephemeral.zeroize();
    }
}

/// Recovers the remote public key and peer-independent Noise state from an
/// Initiation packet after `mac1`/`mac2` validation.
#[must_use]
pub fn decrypt_initiation_message(
    local_static: &WgSecretKey,
    local_public: &[u8; 32],
    msg: &[u8; MESSAGE_INITIATION_SIZE],
) -> Option<InitiationPreflight> {
    let ck0 = initial_chain_key();
    let mut hash = initial_hash(&ck0);
    let mut chain_key = ck0;

    hash = blake2s_256_two(&hash, local_public);
    let eph_remote: [u8; 32] = msg[8..40].try_into().ok()?;
    if validate_x25519_public_key(&eph_remote).is_err() {
        return None;
    }
    chain_key = kdf1(&chain_key, &eph_remote);
    hash = blake2s_256_two(&hash, &eph_remote);

    let ss_le = local_static.agree(&eph_remote).ok()?;
    let (next_ck, mut key1) = kdf2(&chain_key, &ss_le.0);
    chain_key = next_ck;

    let mut static_ct = msg[40..88].to_vec();
    let peer_pk_slice = chacha20_poly1305_open_in_place(&key1, 0, &hash, &mut static_ct).ok()?;
    key1.zeroize();
    let peer_pk: [u8; 32] = peer_pk_slice.try_into().ok()?;
    if validate_x25519_public_key(&peer_pk).is_err() {
        return None;
    }
    hash = blake2s_256_two(&hash, &msg[40..88]);

    Some(InitiationPreflight {
        chain_key,
        hash,
        remote_ephemeral: eph_remote,
        remote_public: peer_pk,
        remote_index: u32::from_le_bytes(msg[4..8].try_into().ok()?),
        timestamp_ciphertext: msg[88..116].try_into().ok()?,
    })
}

/// Builds a handshake Response (`Type 2`) and derives the responder symmetric keypair (`next`).
pub fn build_response_datagram(
    peer: &mut WgPeerProtocol,
    mut init: ConsumedInitiation,
    new_local_index: u32,
    amnezia: &AmneziaWireConfig,
) -> Result<(Vec<u8>, NoiseKeypair), WgCryptoError> {
    let eph = WgSecretKey::generate()?;
    let eph_pub = eph.public_key()?;

    init.hash = blake2s_256_two(&init.hash, &eph_pub);
    init.chain_key = kdf1(&init.chain_key, &eph_pub);

    let ss_ee = eph.agree(&init.remote_ephemeral)?;
    init.chain_key = kdf1(&init.chain_key, &ss_ee.0);

    let ss_es = eph.agree(&peer.handshake.remote_static)?;
    init.chain_key = kdf1(&init.chain_key, &ss_es.0);

    let (next_ck, tau, mut key) = kdf3(&init.chain_key, &peer.handshake.preshared_key);
    init.chain_key = next_ck;
    init.hash = blake2s_256_two(&init.hash, &tau);

    let mut empty_ct = Vec::with_capacity(16);
    chacha20_poly1305_seal_in_place(&key, 0, &init.hash, &mut empty_ct)?;
    key.zeroize();
    init.hash = blake2s_256_two(&init.hash, &empty_ct);

    let mut raw = [0u8; MESSAGE_RESPONSE_SIZE];
    let h2 = amnezia.sample_header_u32(MSG_TYPE_RESPONSE);
    raw[0..4].copy_from_slice(&h2.to_le_bytes());
    raw[4..8].copy_from_slice(&new_local_index.to_le_bytes());
    raw[8..12].copy_from_slice(&init.remote_index.to_le_bytes());
    raw[12..44].copy_from_slice(&eph_pub);
    raw[44..60].copy_from_slice(&empty_ct);
    peer.cookies.add_macs(&mut raw);

    let (recv_key, send_key) = kdf2(&init.chain_key, &[]);
    let keypair = NoiseKeypair {
        send_key,
        recv_key,
        send_nonce: 0,
        local_index: new_local_index,
        remote_index: init.remote_index,
        is_initiator: false,
        created_at: Instant::now(),
        reject_after: Duration::from_secs(amnezia.reject_after_secs.sample()),
        rekey_after: Duration::from_secs(amnezia.rekey_after_secs.sample()),
        replay: AntiReplayWindow::new(),
        first_packet_received: false,
    };

    let wire = wrap_control_message(&raw, MSG_TYPE_RESPONSE, peer.reserved, peer.udp_window, amnezia)?;
    Ok((wire, keypair))
}

/// Consumes a handshake Response (`Type 2`) on the initiator and derives the symmetric keypair.
pub fn consume_response_message(
    local_static: &WgSecretKey,
    msg: &[u8; MESSAGE_RESPONSE_SIZE],
    peer: &mut WgPeerProtocol,
    amnezia: &AmneziaWireConfig,
) -> Result<NoiseKeypair, WgCryptoError> {
    if peer.handshake.phase != HandshakePhase::InitiationCreated {
        return Err(WgCryptoError::InvalidInput);
    }
    let Some(local_eph) = peer.handshake.local_ephemeral.as_ref() else {
        return Err(WgCryptoError::InvalidPrivateKey);
    };
    let eph_remote: [u8; 32] = msg[12..44].try_into().map_err(|_| WgCryptoError::InvalidInput)?;
    validate_x25519_public_key(&eph_remote)?;

    let mut hash = blake2s_256_two(&peer.handshake.hash, &eph_remote);
    let mut chain_key = kdf1(&peer.handshake.chain_key, &eph_remote);

    let ss_ee = local_eph.agree(&eph_remote)?;
    chain_key = kdf1(&chain_key, &ss_ee.0);

    let ss_se = local_static.agree(&eph_remote)?;
    chain_key = kdf1(&chain_key, &ss_se.0);

    let (next_ck, tau, mut key) = kdf3(&chain_key, &peer.handshake.preshared_key);
    chain_key = next_ck;
    hash = blake2s_256_two(&hash, &tau);

    let mut empty_ct = msg[44..60].to_vec();
    let pt = chacha20_poly1305_open_in_place(&key, 0, &hash, &mut empty_ct)?;
    key.zeroize();
    if !pt.is_empty() {
        return Err(WgCryptoError::AeadFailed);
    }

    let sender = u32::from_le_bytes(msg[4..8].try_into().map_err(|_| WgCryptoError::InvalidInput)?);
    let (send_key, recv_key) = kdf2(&chain_key, &[]);
    let keypair = NoiseKeypair {
        send_key,
        recv_key,
        send_nonce: 0,
        local_index: peer.handshake.local_index,
        remote_index: sender,
        is_initiator: true,
        created_at: Instant::now(),
        reject_after: Duration::from_secs(amnezia.reject_after_secs.sample()),
        rekey_after: Duration::from_secs(amnezia.rekey_after_secs.sample()),
        replay: AntiReplayWindow::new(),
        first_packet_received: false,
    };

    peer.handshake.chain_key.zeroize();
    peer.handshake.hash.zeroize();
    peer.handshake.local_ephemeral = None;
    peer.handshake.local_index = 0;
    peer.handshake.remote_index = sender;
    peer.handshake.phase = HandshakePhase::Zeroed;
    chain_key.zeroize();
    hash.zeroize();
    Ok(keypair)
}

/// Wraps a control packet (`148B`/`92B`/`64B`) with `headerProtectionKey`, `S1-S3`, `randomTrailers`, or WARP `reserved`.
pub fn wrap_control_message(
    raw: &[u8],
    msg_type: u32,
    reserved: [u8; 3],
    udp_window: usize,
    amnezia: &AmneziaWireConfig,
) -> Result<Vec<u8>, WgCryptoError> {
    let pad_len = amnezia.padding_for(msg_type);
    let mut payload = raw.to_vec();
    if amnezia.header_protection_key.is_none()
        && !amnezia.modifies_wire_headers()
        && reserved != [0, 0, 0]
        && let Some(slot) = payload.get_mut(1..4)
    {
        slot.copy_from_slice(&reserved);
    }

    let mut wire = vec![0u8; pad_len];
    if pad_len > 0 {
        fill_random(&mut wire)?;
    }
    if let Some(hpk) = amnezia.header_protection_key.as_ref() {
        let Some(&nonce) = wire.first_chunk::<12>() else {
            return Err(WgCryptoError::InvalidInput);
        };
        chacha20_xor_at_offset(hpk, &nonce, 0, &mut payload);
    }
    wire.extend_from_slice(&payload);

    if amnezia.random_trailers && wire.len() < udp_window {
        let max_trailer = (udp_window - wire.len()).saturating_sub(1);
        if max_trailer > 0 {
            let tlen = usize::try_from(sample_u64_inclusive(0, max_trailer as u64)?).unwrap_or(0);
            let start = wire.len();
            wire.resize(start + tlen, 0);
            if let Some(trailer) = wire.get_mut(start..) {
                fill_random(trailer)?;
            }
        }
    }
    Ok(wire)
}

/// Wraps an IP packet (or empty keepalive `&[]`) into a WireGuard/WARP/AWG transport packet.
pub fn seal_transport_packet(
    keypair: &mut NoiseKeypair,
    reserved: [u8; 3],
    udp_window: usize,
    amnezia: &AmneziaWireConfig,
    ip_packet: &[u8],
) -> Result<Vec<u8>, WgCryptoError> {
    if keypair.send_nonce >= REJECT_AFTER_MESSAGES || keypair.created_at.elapsed() >= keypair.reject_after {
        return Err(WgCryptoError::InvalidInput);
    }
    let counter = keypair.send_nonce;
    keypair.send_nonce = keypair.send_nonce.saturating_add(1);

    let pad_len = amnezia.padding_for(MSG_TYPE_TRANSPORT);
    let padded_pt_len = if ip_packet.is_empty() {
        0
    } else {
        (ip_packet.len() + (PADDING_MULTIPLE - 1)) & !(PADDING_MULTIPLE - 1)
    };

    let extra_content_pad = if !ip_packet.is_empty()
        && let Some(range) = amnezia.content_padding_bytes
    {
        let sampled = usize::try_from(range.sample()).unwrap_or(0);
        let overhead = pad_len + MESSAGE_TRANSPORT_HEADER_SIZE + padded_pt_len + AEAD_TAG_SIZE;
        let room = udp_window.saturating_sub(overhead);
        sampled.min(room)
    } else if !ip_packet.is_empty() && amnezia.random_trailers {
        let overhead = pad_len + MESSAGE_TRANSPORT_HEADER_SIZE + padded_pt_len + AEAD_TAG_SIZE;
        let room = udp_window.saturating_sub(overhead);
        if room > 1 {
            usize::try_from(sample_u64_inclusive(0, (room - 1) as u64)?).unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };

    let mut plaintext = Vec::with_capacity(padded_pt_len + extra_content_pad);
    plaintext.extend_from_slice(ip_packet);
    plaintext.resize(padded_pt_len + extra_content_pad, 0);
    chacha20_poly1305_seal_in_place(&keypair.send_key, counter, &[], &mut plaintext)?;

    let mut header = [0u8; MESSAGE_TRANSPORT_HEADER_SIZE];
    let h4 = amnezia.sample_header_u32(MSG_TYPE_TRANSPORT);
    header[0..4].copy_from_slice(&h4.to_le_bytes());
    if amnezia.header_protection_key.is_none() && !amnezia.modifies_wire_headers() && reserved != [0, 0, 0] {
        header[1..4].copy_from_slice(&reserved);
    }
    header[4..8].copy_from_slice(&keypair.remote_index.to_le_bytes());
    header[8..16].copy_from_slice(&counter.to_le_bytes());

    let mut wire = vec![0u8; pad_len + MESSAGE_TRANSPORT_HEADER_SIZE + plaintext.len()];
    if pad_len > 0
        && let Some(pad_slice) = wire.get_mut(..pad_len)
    {
        fill_random(pad_slice)?;
    }
    if let Some(hpk) = amnezia.header_protection_key.as_ref() {
        if pad_len < 12 {
            return Err(WgCryptoError::InvalidInput);
        }
        let Some(&nonce) = wire.first_chunk::<12>() else {
            return Err(WgCryptoError::InvalidInput);
        };
        chacha20_xor_at_offset(hpk, &nonce, 0, &mut header);
    }
    let Some((_, after_pad)) = wire.split_at_mut_checked(pad_len) else {
        return Err(WgCryptoError::InvalidInput);
    };
    let Some((header_slot, ct_slot)) = after_pad.split_at_mut_checked(MESSAGE_TRANSPORT_HEADER_SIZE)
    else {
        return Err(WgCryptoError::InvalidInput);
    };
    header_slot.copy_from_slice(&header);
    ct_slot.copy_from_slice(&plaintext);
    Ok(wire)
}

/// Decodes outer WireGuard/WARP/AWG framing, decrypts any `headerProtectionKey`, and classifies the packet.
#[must_use]
pub fn decode_outer_packet(raw_packet: &[u8], amnezia: &AmneziaWireConfig) -> DecodedPacket {
    if raw_packet.len() < 4 {
        return DecodedPacket::JunkOrUnknown;
    }
    // Check control messages (Initiation, Response, CookieReply) and Transport.
    let mut candidates = Vec::new();
    let specs = [
        (MSG_TYPE_INITIATION, MESSAGE_INITIATION_SIZE, &amnezia.h1_init),
        (MSG_TYPE_RESPONSE, MESSAGE_RESPONSE_SIZE, &amnezia.h2_response),
        (MSG_TYPE_COOKIE_REPLY, MESSAGE_COOKIE_REPLY_SIZE, &amnezia.h3_cookie),
        (MSG_TYPE_TRANSPORT, MESSAGE_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE, &amnezia.h4_transport),
    ];

    for (kind, base_size, range) in specs {
        let pad = amnezia.padding_for(kind);
        let min_len = pad + base_size;
        let len_matches = if kind == MSG_TYPE_TRANSPORT || amnezia.random_trailers {
            raw_packet.len() >= min_len
        } else {
            raw_packet.len() == min_len
        };
        if !len_matches {
            continue;
        }
        let Some(&hdr_chunk) = raw_packet.get(pad..pad + 4).and_then(|s| s.first_chunk::<4>())
        else {
            continue;
        };
        let mut hdr4 = hdr_chunk;
        if let Some(hpk) = amnezia.header_protection_key.as_ref() {
            if pad < 12 {
                continue;
            }
            let Some(&nonce) = raw_packet.first_chunk::<12>() else {
                continue;
            };
            chacha20_xor_at_offset(hpk, &nonce, 0, &mut hdr4);
        } else if !amnezia.modifies_wire_headers() {
            // Tolerance for Cloudflare WARP `reserved` bytes [1..4] on standard headers.
            hdr4[1] = 0;
            hdr4[2] = 0;
            hdr4[3] = 0;
        }
        let msg_type_val = u32::from_le_bytes(hdr4);
        if range.contains(u64::from(msg_type_val)) {
            candidates.push((kind, pad, base_size));
        }
    }

    let Some(&(kind, pad, base_size)) = candidates.first() else {
        return DecodedPacket::JunkOrUnknown;
    };

    match kind {
        MSG_TYPE_INITIATION => {
            let Some(mut body) = raw_packet
                .get(pad..pad + base_size)
                .and_then(|s| <[u8; MESSAGE_INITIATION_SIZE]>::try_from(s).ok())
            else {
                return DecodedPacket::JunkOrUnknown;
            };
            if !finish_unprotect_control(raw_packet, pad, amnezia, &mut body) {
                return DecodedPacket::JunkOrUnknown;
            }
            DecodedPacket::Initiation {
                wire_without_pad_and_trailer: body,
            }
        }
        MSG_TYPE_RESPONSE => {
            let Some(mut body) = raw_packet
                .get(pad..pad + base_size)
                .and_then(|s| <[u8; MESSAGE_RESPONSE_SIZE]>::try_from(s).ok())
            else {
                return DecodedPacket::JunkOrUnknown;
            };
            if !finish_unprotect_control(raw_packet, pad, amnezia, &mut body) {
                return DecodedPacket::JunkOrUnknown;
            }
            DecodedPacket::Response {
                wire_without_pad_and_trailer: body,
            }
        }
        MSG_TYPE_COOKIE_REPLY => {
            let Some(mut body) = raw_packet
                .get(pad..pad + base_size)
                .and_then(|s| <[u8; MESSAGE_COOKIE_REPLY_SIZE]>::try_from(s).ok())
            else {
                return DecodedPacket::JunkOrUnknown;
            };
            if !finish_unprotect_control(raw_packet, pad, amnezia, &mut body) {
                return DecodedPacket::JunkOrUnknown;
            }
            DecodedPacket::CookieReply {
                wire_without_pad_and_trailer: body,
            }
        }
        MSG_TYPE_TRANSPORT => {
            let Some(mut header) = raw_packet
                .get(pad..pad + MESSAGE_TRANSPORT_HEADER_SIZE)
                .and_then(|s| <[u8; MESSAGE_TRANSPORT_HEADER_SIZE]>::try_from(s).ok())
            else {
                return DecodedPacket::JunkOrUnknown;
            };
            if let Some(hpk) = amnezia.header_protection_key.as_ref() {
                let Some(&nonce) = raw_packet.first_chunk::<12>() else {
                    return DecodedPacket::JunkOrUnknown;
                };
                chacha20_xor_at_offset(hpk, &nonce, 0, &mut header);
            }
            let (Some(&recv_bytes), Some(&counter_bytes)) = (
                header.get(4..8).and_then(|s| s.first_chunk::<4>()),
                header.get(8..16).and_then(|s| s.first_chunk::<8>()),
            ) else {
                return DecodedPacket::JunkOrUnknown;
            };
            let receiver_index = u32::from_le_bytes(recv_bytes);
            let counter = u64::from_le_bytes(counter_bytes);
            let Some(ct_slice) = raw_packet.get(pad + MESSAGE_TRANSPORT_HEADER_SIZE..) else {
                return DecodedPacket::JunkOrUnknown;
            };
            DecodedPacket::Transport {
                receiver_index,
                counter,
                ciphertext: ct_slice.to_vec(),
                total_padded_or_decrypted_len: raw_packet.len().saturating_sub(AEAD_TAG_SIZE),
            }
        }
        _ => DecodedPacket::JunkOrUnknown,
    }
}

fn finish_unprotect_control(
    raw_packet: &[u8],
    _pad: usize,
    amnezia: &AmneziaWireConfig,
    body: &mut [u8],
) -> bool {
    if let Some(hpk) = amnezia.header_protection_key.as_ref() {
        let Some(&nonce) = raw_packet.first_chunk::<12>() else {
            return false;
        };
        chacha20_xor_at_offset(hpk, &nonce, 0, body);
    } else if !amnezia.modifies_wire_headers()
        && let Some(reserved) = body.get_mut(1..4)
    {
        reserved.fill(0);
    }
    true
}

/// Validates decrypted WireGuard transport plaintext and trims trailing 16B/content padding to the exact L3 IP packet length.
#[must_use]
pub fn extract_ip_packet(plaintext: &[u8]) -> Option<&[u8]> {
    if plaintext.is_empty() {
        return Some(&[]);
    }
    let version = plaintext.first()? >> 4;
    let total_len = match version {
        4 => {
            if plaintext.len() < 20 {
                return None;
            }
            let len_bytes = plaintext.get(2..4)?.first_chunk::<2>()?;
            usize::from(u16::from_be_bytes(*len_bytes))
        }
        6 => {
            if plaintext.len() < 40 {
                return None;
            }
            let len_bytes = plaintext.get(4..6)?.first_chunk::<2>()?;
            40 + usize::from(u16::from_be_bytes(*len_bytes))
        }
        _ => return None,
    };
    plaintext.get(..total_len)
}

/// Endpoint packet transported over [`InMemoryWgPacketChannel`].
#[derive(Clone, Debug)]
pub struct InMemoryDatagram {
    pub from: SocketAddr,
    pub payload: Vec<u8>,
}

/// One side of a bidirectional in-memory UDP-like datagram channel (with optional FIFO latency & capture).
pub struct InMemoryWgEndpointIo {
    pub local_addr: SocketAddr,
    pub rx: mpsc::Receiver<InMemoryDatagram>,
    peer_tx: mpsc::Sender<InMemoryDatagram>,
    delay: Option<(Duration, mpsc::UnboundedSender<(tokio::time::Instant, InMemoryDatagram)>)>,
    captured: Arc<Mutex<VecDeque<InMemoryDatagram>>>,
}

impl InMemoryWgEndpointIo {
    /// Sends one outer packet toward the remote endpoint.
    pub async fn send_to(&self, payload: Vec<u8>) -> Result<(), &'static str> {
        let pkt = InMemoryDatagram {
            from: self.local_addr,
            payload,
        };
        {
            let mut cap = self.captured.lock().await;
            cap.push_back(pkt.clone());
            while cap.len() > 256 {
                cap.pop_front();
            }
        }
        if let Some((one_way_delay, delay_tx)) = &self.delay {
            let due = tokio::time::Instant::now() + *one_way_delay;
            delay_tx
                .send((due, pkt))
                .map_err(|_| "channel closed")
        } else {
            self.peer_tx.send(pkt).await.map_err(|_| "channel closed")
        }
    }

    pub async fn recv(&mut self) -> Option<InMemoryDatagram> {
        self.rx.recv().await
    }

    #[must_use]
    pub fn captured_handle(&self) -> Arc<Mutex<VecDeque<InMemoryDatagram>>> {
        Arc::clone(&self.captured)
    }

    #[cfg(test)]
    pub async fn captured_packets(&self) -> Vec<Vec<u8>> {
        self.captured
            .lock()
            .await
            .iter()
            .map(|p| p.payload.clone())
            .collect()
    }
}

fn spawn_fifo_delay_worker(
    peer_tx: mpsc::Sender<InMemoryDatagram>,
) -> mpsc::UnboundedSender<(tokio::time::Instant, InMemoryDatagram)> {
    let (tx, mut rx) = mpsc::unbounded_channel::<(tokio::time::Instant, InMemoryDatagram)>();
    tokio::spawn(async move {
        while let Some((due, pkt)) = rx.recv().await {
            let now = tokio::time::Instant::now();
            if due > now {
                tokio::time::sleep_until(due).await;
            }
            if peer_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });
    tx
}

/// Pair of connected bidirectional in-memory UDP channels for headless protocol testing & RTT benchmarks.
#[must_use]
pub fn in_memory_wg_channel_pair(
    addr_a: SocketAddr,
    addr_b: SocketAddr,
    one_way_delay: Duration,
    capacity: usize,
) -> (InMemoryWgEndpointIo, InMemoryWgEndpointIo) {
    let (tx_a_to_b, rx_b) = mpsc::channel(capacity.max(64));
    let (tx_b_to_a, rx_a) = mpsc::channel(capacity.max(64));
    let delay_a = if one_way_delay.is_zero() {
        None
    } else {
        Some((one_way_delay, spawn_fifo_delay_worker(tx_a_to_b.clone())))
    };
    let delay_b = if one_way_delay.is_zero() {
        None
    } else {
        Some((one_way_delay, spawn_fifo_delay_worker(tx_b_to_a.clone())))
    };
    let io_a = InMemoryWgEndpointIo {
        local_addr: addr_a,
        rx: rx_a,
        peer_tx: tx_a_to_b,
        delay: delay_a,
        captured: Arc::new(Mutex::new(VecDeque::new())),
    };
    let io_b = InMemoryWgEndpointIo {
        local_addr: addr_b,
        rx: rx_b,
        peer_tx: tx_b_to_a,
        delay: delay_b,
        captured: Arc::new(Mutex::new(VecDeque::new())),
    };
    (io_a, io_b)
}

/// Formats IP address bytes as raw 4B or 16B source identifier for WireGuard cookie MAC calculation.
#[must_use]
pub fn ip_cookie_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

#[cfg(test)]
#[path = "../unit_tests/wg_replay_window_bounds_tests.rs"]
mod wg_replay_window_bounds_tests;
