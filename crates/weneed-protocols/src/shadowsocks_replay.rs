#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Replay protection, UDP sliding windows, Ping-Pong Bloom rings, and rate limiters.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::blake3_derive_key;

use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use crate::shadowsocks_crypto::fill_random;

/// Exact SS-2022 salt replay cache TTL (`61_000 ms`): covers ±30s timestamp window across
/// integer-second boundaries (`t = 0` with `ts = now + 30s` remains rejected at `t = +60s`).
pub const SS2022_SALT_CACHE_TTL_MS: i64 = 61_000;
pub const SS2022_MAX_TIME_DIFF_SECS: i64 = 30;
pub const SS2022_MAX_PACKET_ID: u64 = u64::MAX - 8192;
pub const SS2022_UDP_WINDOW_BITS: u64 = 127 * 64; // 8128 bits
pub const SS2022_UDP_SERVER_ROTATION_SECS: u64 = 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SaltCheckError {
    Duplicate,
    CacheFull,
    ClockRollback,
}

struct TimedSaltEntry {
    salt: [u8; 32],
    salt_len: u8,
    expires_at_ms: i64,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct SaltKey {
    bytes: [u8; 32],
    len: u8,
}

impl SaltKey {
    fn from_slice(salt: &[u8]) -> Option<Self> {
        if salt.is_empty() || salt.len() > 32 {
            return None;
        }
        let len = u8::try_from(salt.len()).ok()?;
        let mut bytes = [0u8; 32];
        bytes.get_mut(..salt.len())?.copy_from_slice(salt);
        Some(Self { bytes, len })
    }
}

struct SaltReplayInner {
    max_replays: usize,
    entries: HashMap<SaltKey, i64>,
    expiry_queue: VecDeque<TimedSaltEntry>,
    max_observed_now_ms: i64,
}

/// Per-inbound Fail-Closed SS-2022 salt replay cache (`61s` TTL, post-auth registration,
/// bounded `maxReplays`, and local clock rollback pause).
pub struct Ss2022SaltReplayCache {
    inner: Mutex<SaltReplayInner>,
    ntp_clock: Option<Arc<NtpClock>>,
}

impl Ss2022SaltReplayCache {
    #[must_use]
    pub fn new(max_replays: u32, ntp_clock: Option<Arc<NtpClock>>) -> Self {
        Self {
            inner: Mutex::new(SaltReplayInner {
                max_replays: (max_replays as usize).max(1),
                entries: HashMap::new(),
                expiry_queue: VecDeque::new(),
                max_observed_now_ms: i64::MIN,
            }),
            ntp_clock,
        }
    }

    #[must_use]
    pub fn now_ms(&self) -> i64 {
        self.ntp_clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |c| c.now_unix_ms())
    }

    /// Evaluates whether a packet/handshake UNIX-seconds timestamp fits within `±30s`.
    #[must_use]
    pub fn is_timestamp_valid_at(header_epoch_secs: u64, now_ms: i64) -> bool {
        let Ok(hdr) = i64::try_from(header_epoch_secs) else {
            return false;
        };
        let now_secs = now_ms.div_euclid(1000);
        now_secs.abs_diff(hdr) <= SS2022_MAX_TIME_DIFF_SECS as u64
    }

    fn precheck_locked(
        guard: &mut SaltReplayInner,
        key: SaltKey,
        now_ms: i64,
    ) -> Result<(), SaltCheckError> {
        if now_ms < guard.max_observed_now_ms {
            return Err(SaltCheckError::ClockRollback);
        }
        guard.max_observed_now_ms = now_ms;
        Self::evict_expired_locked(guard, now_ms);
        if guard.entries.contains_key(&key) {
            return Err(SaltCheckError::Duplicate);
        }
        if guard.entries.len() >= guard.max_replays {
            return Err(SaltCheckError::CacheFull);
        }
        Ok(())
    }

    fn insert_verified_locked(
        guard: &mut SaltReplayInner,
        key: SaltKey,
        now_ms: i64,
    ) -> Result<(), SaltCheckError> {
        Self::precheck_locked(guard, key, now_ms)?;
        let expires_at_ms = now_ms.saturating_add(SS2022_SALT_CACHE_TTL_MS);
        guard.entries.insert(key, expires_at_ms);
        guard.expiry_queue.push_back(TimedSaltEntry {
            salt: key.bytes,
            salt_len: key.len,
            expires_at_ms,
        });
        Ok(())
    }

    /// Samples clock inside cache lock so concurrent threads never trigger spurious rollback.
    ///
    /// # Errors
    /// Returns `SaltCheckError` if `salt` has invalid length, was already seen, the cache is full,
    /// or the local clock moved backwards.
    pub fn precheck(&self, salt: &[u8]) -> Result<i64, SaltCheckError> {
        let Some(key) = SaltKey::from_slice(salt) else {
            return Err(SaltCheckError::Duplicate);
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ms = self.now_ms();
        Self::precheck_locked(&mut guard, key, now_ms)?;
        Ok(now_ms)
    }

    /// Samples clock inside cache lock and inserts verified `salt` after AEAD auth succeeds.
    ///
    /// # Errors
    /// Returns `SaltCheckError` if `salt` has invalid length, is a duplicate, the cache is full,
    /// or the local clock moved backwards.
    pub fn insert_verified(&self, salt: &[u8]) -> Result<(), SaltCheckError> {
        let Some(key) = SaltKey::from_slice(salt) else {
            return Err(SaltCheckError::Duplicate);
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now_ms = self.now_ms();
        Self::insert_verified_locked(&mut guard, key, now_ms)
    }

    /// Pre-auth check before header AEAD decryption:
    /// - Enforces monotonic `now_ms` rollback pause
    /// - Purges strictly expired entries (`now_ms >= expires_at_ms`)
    /// - Rejects duplicates and Fail-Closed when unexpired entries hit `max_replays`
    ///
    /// # Errors
    /// Returns `SaltCheckError` on invalid length, duplicate salt, full cache, or clock rollback.
    #[cfg(test)]
    pub fn precheck_at(&self, salt: &[u8], now_ms: i64) -> Result<(), SaltCheckError> {
        let Some(key) = SaltKey::from_slice(salt) else {
            return Err(SaltCheckError::Duplicate);
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::precheck_locked(&mut guard, key, now_ms)
    }

    /// Post-auth registration: inserts `salt` ONLY AFTER header AEAD decryption succeeds.
    ///
    /// # Errors
    /// Returns `SaltCheckError` on invalid length, duplicate salt, full cache, or clock rollback.
    #[cfg(test)]
    pub fn insert_verified_at(
        &self,
        salt: &[u8],
        now_ms: i64,
    ) -> Result<(), SaltCheckError> {
        let Some(key) = SaltKey::from_slice(salt) else {
            return Err(SaltCheckError::Duplicate);
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::insert_verified_locked(&mut guard, key, now_ms)
    }

    #[cfg(test)]
    pub fn active_len_at(&self, now_ms: i64) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::evict_expired_locked(&mut guard, now_ms);
        guard.entries.len()
    }

    fn evict_expired_locked(guard: &mut SaltReplayInner, now_ms: i64) {
        while let Some(front) = guard.expiry_queue.front() {
            if front.expires_at_ms > now_ms {
                break;
            }
            let Some(popped) = guard.expiry_queue.pop_front() else {
                break;
            };
            let key = SaltKey {
                bytes: popped.salt,
                len: popped.salt_len,
            };
            if guard
                .entries
                .get(&key)
                .is_some_and(|&exp| exp == popped.expires_at_ms && exp <= now_ms)
            {
                guard.entries.remove(&key);
            }
        }
    }
}

/// 8128-bit (`127 * u64`) sliding replay window for SS-2022 UDP packet IDs.
///
/// Rejects `packet_id > u64::MAX - 8192` and handles `packet_id == 0` cleanly.
pub struct Ss2022PacketWindowFilter {
    initialized: bool,
    last_packet_id: u64,
    bitmap: [u64; 127],
}

impl Default for Ss2022PacketWindowFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl Ss2022PacketWindowFilter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            last_packet_id: 0,
            bitmap: [0u64; 127],
        }
    }

    /// Validates and records `packet_id`. Returns `true` if fresh and accepted.
    pub fn validate_and_insert(&mut self, packet_id: u64) -> bool {
        if packet_id > SS2022_MAX_PACKET_ID {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.last_packet_id = packet_id;
            self.bitmap[0] = 1;
            return true;
        }
        if packet_id > self.last_packet_id {
            let diff = packet_id - self.last_packet_id;
            if diff >= SS2022_UDP_WINDOW_BITS {
                self.bitmap.fill(0);
            } else {
                let word_shift = usize::try_from(diff / 64).unwrap_or(self.bitmap.len());
                let bit_shift = u32::try_from(diff % 64).unwrap_or(0);
                if word_shift > 0 && word_shift < self.bitmap.len() {
                    let keep = self.bitmap.len() - word_shift;
                    self.bitmap.copy_within(..keep, word_shift);
                    if let Some(prefix) = self.bitmap.get_mut(..word_shift) {
                        prefix.fill(0);
                    }
                }
                if bit_shift > 0 {
                    let mut carry = 0u64;
                    for word in &mut self.bitmap {
                        let next_carry = *word >> (64 - bit_shift);
                        *word = (*word << bit_shift) | carry;
                        carry = next_carry;
                    }
                }
            }
            self.last_packet_id = packet_id;
            self.bitmap[0] |= 1;
            return true;
        }
        let diff = self.last_packet_id - packet_id;
        if diff >= SS2022_UDP_WINDOW_BITS {
            return false;
        }
        let word_idx = usize::try_from(diff / 64).unwrap_or(self.bitmap.len());
        let bit_mask = 1u64 << (diff % 64);
        let Some(slot) = self.bitmap.get_mut(word_idx) else {
            return false;
        };
        if (*slot & bit_mask) != 0 {
            return false;
        }
        *slot |= bit_mask;
        true
    }
}

/// Keyed 2-generation Ping-Pong Bloom filter for legacy Shadowsocks AEAD salt replay detection.
///
/// Server inbounds default to ~1,000,000 items (`k = 20`, ~1.8 MB per ring, lazily allocated, `< 1e-6` FPP);
/// client outbounds default to ~10,000 items (`k = 20`, ~18 KB per ring) for server response salts.
struct BloomRing {
    bits: Vec<u64>,
    bit_count: u64,
    hashes: usize,
    inserted: usize,
    max_items: usize,
}

impl BloomRing {
    fn new(expected_items: usize, hashes: usize) -> Self {
        // 29 bits per expected item at k=20 yields < 1e-6 FPP (`-ln(1e-6)/(ln 2)^2 ≈ 28.75`).
        let total_bits = (expected_items.saturating_mul(29)).max(2048);
        let words = total_bits.div_ceil(64);
        Self {
            bits: vec![0u64; words],
            bit_count: (words as u64) * 64,
            hashes,
            inserted: 0,
            max_items: expected_items.max(64),
        }
    }

    fn contains(&self, h1: u64, h2: u64) -> bool {
        for i in 0..self.hashes {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2))) % self.bit_count;
            let word = usize::try_from(idx / 64).unwrap_or(self.bits.len());
            let mask = 1u64 << (idx % 64);
            let Some(&slot) = self.bits.get(word) else {
                return false;
            };
            if (slot & mask) == 0 {
                return false;
            }
        }
        true
    }

    fn insert(&mut self, h1: u64, h2: u64) {
        for i in 0..self.hashes {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2))) % self.bit_count;
            let word = usize::try_from(idx / 64).unwrap_or(self.bits.len());
            let mask = 1u64 << (idx % 64);
            if let Some(slot) = self.bits.get_mut(word) {
                *slot |= mask;
            }
        }
        self.inserted += 1;
    }

    fn reset(&mut self) {
        self.bits.fill(0);
        self.inserted = 0;
    }
}

struct PingPongInner {
    expected_items: usize,
    hashes: usize,
    secret_key: [u8; 16],
    active: Option<BloomRing>,
    previous: Option<BloomRing>,
}

/// Keyed Ping-Pong Bloom filter protecting legacy AEAD salts against replay & table-flooding.
pub struct PingPongBloomFilter {
    inner: Mutex<PingPongInner>,
}

impl PingPongBloomFilter {
    #[must_use]
    pub fn new_server() -> Self {
        // 1,000,000 total capacity across two rings => 500,000 items per generation at < 1e-6 FPP.
        Self::with_ring_capacity(500_000, 20)
    }

    #[must_use]
    pub fn new_client() -> Self {
        // 10,000 total capacity across two rings => 5,000 items per generation at < 1e-6 FPP.
        Self::with_ring_capacity(5_000, 20)
    }

    #[must_use]
    pub fn with_ring_capacity(ring_items: usize, hashes: usize) -> Self {
        let mut secret_key = [0u8; 16];
        let _ = fill_random(&mut secret_key);
        Self {
            inner: Mutex::new(PingPongInner {
                expected_items: ring_items.max(64),
                hashes: hashes.max(4),
                secret_key,
                active: None,
                previous: None,
            }),
        }
    }

    fn hash_pair(secret_key: &[u8; 16], salt: &[u8]) -> (u64, u64) {
        let mut km = Vec::with_capacity(16 + salt.len());
        km.extend_from_slice(secret_key);
        km.extend_from_slice(salt);
        let [
            a0, a1, a2, a3, a4, a5, a6, a7,
            b0, b1, b2, b3, b4, b5, b6, b7,
            ..,
        ] = *blake3_derive_key("weneed-ss-bloom-v1", &km);
        let h1 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
        let h2 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]) | 1;
        (h1, h2)
    }

    /// Checks whether `salt` has already been seen; if not, records it ONLY after `commit` or
    /// directly returns `false` on duplicate. Call `insert` separately when pre-checking before auth!
    pub fn contains(&self, salt: &[u8]) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(active) = &guard.active else {
            return false;
        };
        let (h1, h2) = Self::hash_pair(&guard.secret_key, salt);
        if active.contains(h1, h2) {
            return true;
        }
        guard
            .previous
            .as_ref()
            .is_some_and(|prev| prev.contains(h1, h2))
    }

    /// Checks and inserts `salt` atomically; returns `false` if duplicate, `true` if inserted.
    pub fn check_and_insert(&self, salt: &[u8]) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected_items = guard.expected_items;
        let hashes = guard.hashes;
        let secret_key = guard.secret_key;
        let (h1, h2) = Self::hash_pair(&secret_key, salt);
        if guard
            .active
            .as_ref()
            .is_some_and(|a| a.contains(h1, h2))
            || guard
                .previous
                .as_ref()
                .is_some_and(|p| p.contains(h1, h2))
        {
            return false;
        }
        if guard.active.is_none() {
            guard.active = Some(BloomRing::new(expected_items, hashes));
            guard.previous = Some(BloomRing::new(expected_items, hashes));
        }
        let rotate = guard
            .active
            .as_ref()
            .is_some_and(|a| a.inserted >= a.max_items);
        if rotate {
            let mut prev = guard
                .previous
                .take()
                .unwrap_or_else(|| BloomRing::new(expected_items, hashes));
            prev.reset();
            let old_active = guard.active.replace(prev);
            guard.previous = old_active;
        }
        if let Some(active) = &mut guard.active {
            active.insert(h1, h2);
        }
        true
    }
}

/// Per-source `(srcIp, srcPort)` $O(1)$ hot user cache and per-source-IP consecutive trial
/// decryption failure limiter for `allowLegacyMultiUser` UDP inbounds.
struct LegacyUdpCacheState {
    src_user_cache: HashMap<SocketAddr, (Box<str>, Instant)>,
    ip_failures: HashMap<IpAddr, (u32, Instant)>,
}

pub struct LegacyMultiUserUdpGuard {
    state: Mutex<LegacyUdpCacheState>,
}

impl Default for LegacyMultiUserUdpGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl LegacyMultiUserUdpGuard {
    const MAX_CACHE_ENTRIES: usize = 4096;
    const MAX_IP_TRACKED: usize = 4096;
    const CACHE_TTL: Duration = Duration::from_secs(120);
    const FAILURE_WINDOW: Duration = Duration::from_secs(5);
    const MAX_CONSECUTIVE_FAILURES: u32 = 16;

    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(LegacyUdpCacheState {
                src_user_cache: HashMap::new(),
                ip_failures: HashMap::new(),
            }),
        }
    }

    pub fn cached_account_id(&self, src: SocketAddr) -> Option<Box<str>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if let Some((account_id, seen_at)) = guard.src_user_cache.get(&src) {
            if now.duration_since(*seen_at) <= Self::CACHE_TTL {
                return Some(account_id.clone());
            }
            guard.src_user_cache.remove(&src);
        }
        None
    }

    pub fn record_hit(&self, src: SocketAddr, account_id: &str) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if guard.src_user_cache.len() >= Self::MAX_CACHE_ENTRIES {
            guard
                .src_user_cache
                .retain(|_, (_, ts)| now.duration_since(*ts) <= Self::CACHE_TTL);
            if guard.src_user_cache.len() >= Self::MAX_CACHE_ENTRIES {
                guard.src_user_cache.clear();
            }
        }
        guard
            .src_user_cache
            .insert(src, (account_id.into(), now));
        guard.ip_failures.remove(&src.ip());
    }

    /// Returns `true` if `src.ip()` is currently rate-limited due to consecutive failures.
    pub fn is_rate_limited(&self, ip: IpAddr) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if let Some(&(count, window_start)) = guard.ip_failures.get(&ip) {
            if now.duration_since(window_start) > Self::FAILURE_WINDOW {
                guard.ip_failures.remove(&ip);
                return false;
            }
            return count >= Self::MAX_CONSECUTIVE_FAILURES;
        }
        false
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if guard.ip_failures.len() >= Self::MAX_IP_TRACKED {
            guard
                .ip_failures
                .retain(|_, (_, ts)| now.duration_since(*ts) <= Self::FAILURE_WINDOW);
            if guard.ip_failures.len() >= Self::MAX_IP_TRACKED {
                guard.ip_failures.clear();
            }
        }
        match guard.ip_failures.get_mut(&ip) {
            Some((count, start)) => {
                if now.duration_since(*start) > Self::FAILURE_WINDOW {
                    *count = 1;
                    *start = now;
                } else {
                    *count = count.saturating_add(1);
                }
            }
            None => {
                guard.ip_failures.insert(ip, (1, now));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss2022_salt_cache_61s_boundary_fail_closed_and_rollback() {
        let cache = Ss2022SaltReplayCache::new(2, None);
        let s1 = [1u8; 16];
        let s2 = [2u8; 16];
        let s3 = [3u8; 16];

        // Future timestamp (+30s) accepted at t=0
        let t0 = 1_700_000_000_000i64;
        assert!(Ss2022SaltReplayCache::is_timestamp_valid_at(1_700_000_030, t0));
        cache.precheck_at(&s1, t0).unwrap();
        cache.insert_verified_at(&s1, t0).unwrap();

        // Fill capacity 2 at t0 + 1000
        cache.insert_verified_at(&s2, t0 + 1000).unwrap();
        assert_eq!(cache.precheck_at(&s3, t0 + 2000), Err(SaltCheckError::CacheFull));

        // Clock rollback pauses acceptance even for fresh salt s3!
        assert_eq!(cache.precheck_at(&s3, t0 + 1500), Err(SaltCheckError::ClockRollback));

        // At t = +60s (60_000 ms), s1 MUST STILL be rejected as Duplicate and cache remains full!
        assert_eq!(cache.precheck_at(&s1, t0 + 60_000), Err(SaltCheckError::Duplicate));
        assert_eq!(cache.precheck_at(&s3, t0 + 60_000), Err(SaltCheckError::CacheFull));

        // At t = +61s (61_000 ms), s1 expires and s3 is allowed
        assert!(cache.precheck_at(&s3, t0 + 61_000).is_ok());
        cache.insert_verified_at(&s3, t0 + 61_000).unwrap();
        assert_eq!(cache.active_len_at(t0 + 61_000), 2);
    }

    #[test]
    fn udp_8128_bit_sliding_window_and_upper_bound() {
        let mut w = Ss2022PacketWindowFilter::new();
        assert!(w.validate_and_insert(0));
        assert!(!w.validate_and_insert(0)); // duplicate 0
        assert!(w.validate_and_insert(10));
        assert!(w.validate_and_insert(5));
        assert!(!w.validate_and_insert(5));

        // Advance right up to window width (last = 8137)
        assert!(w.validate_and_insert(10 + 8127));
        assert!(!w.validate_and_insert(10)); // age = 8127 < 8128 -> duplicate bit 8127 preserved
        assert!(w.validate_and_insert(11)); // age = 8126 < 8128 -> still inside window
        assert!(!w.validate_and_insert(9)); // age = 8128 >= 8128 -> outside window

        let mut fresh = Ss2022PacketWindowFilter::new();
        assert!(fresh.validate_and_insert(10 + 8127));
        assert!(fresh.validate_and_insert(10)); // age = 8127 < 8128 -> unseen slot accepted
        assert!(!fresh.validate_and_insert(10)); // replay rejected
        assert!(!fresh.validate_and_insert(9)); // age = 8128 >= 8128 -> outside window

        assert!(!w.validate_and_insert(u64::MAX - 8191));
        assert!(w.validate_and_insert(u64::MAX - 8192));
    }

    #[test]
    fn ping_pong_bloom_detects_duplicates_and_rotates() {
        let bloom = PingPongBloomFilter::with_ring_capacity(256, 20);
        assert!(bloom.check_and_insert(&[9u8; 32]));
        assert!(!bloom.check_and_insert(&[9u8; 32]));
        for i in 1..600u32 {
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_le_bytes());
            assert!(bloom.check_and_insert(&s));
        }
        // Recent item still rejected after rotation
        let mut recent = [0u8; 32];
        recent[..4].copy_from_slice(&599u32.to_le_bytes());
        assert!(!bloom.check_and_insert(&recent));
    }
}
