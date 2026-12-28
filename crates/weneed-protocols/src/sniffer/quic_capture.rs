// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-flow CRYPTO capture. Each stream offset has one payload slot, including
//! when retransmissions use different fragment boundaries.

use super::MAX_QUIC_CRYPTO_BYTES;

const COVERAGE_BYTES: usize = MAX_QUIC_CRYPTO_BYTES.div_ceil(8);

#[derive(Clone, Debug, Default)]
pub(super) struct Capture {
    bytes: Vec<u8>,
    contiguous: usize,
    // Only offsets beyond the contiguous prefix need a presence bit.
    received: Option<Box<[u8; COVERAGE_BYTES]>>,
}

impl Capture {
    pub(super) fn prefix(&self) -> &[u8] {
        &self.bytes[..self.contiguous]
    }

    #[cfg(test)]
    pub(super) fn payload_capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(super) fn insert(&mut self, offset: usize, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(end) = offset
            .checked_add(data.len())
            .filter(|&end| end <= MAX_QUIC_CRYPTO_BYTES)
        else {
            return false;
        };
        if end <= self.contiguous {
            return true;
        }
        if end > self.bytes.capacity() {
            // Keep geometric growth without reserving past the capture limit.
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .clamp(end, MAX_QUIC_CRYPTO_BYTES);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        let start = offset.max(self.contiguous);
        let tail = &data[start - offset..];
        if start == self.contiguous && self.received.is_none() {
            self.bytes.extend_from_slice(tail);
            self.contiguous = end;
            return true;
        }

        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        let received = self
            .received
            .get_or_insert_with(|| Box::new([0; COVERAGE_BYTES]));
        for (pos, &byte) in (start..end).zip(tail) {
            let bit = 1 << (pos % 8);
            let mask = &mut received[pos / 8];
            if *mask & bit == 0 {
                self.bytes[pos] = byte;
                *mask |= bit;
            }
        }
        while self.contiguous < self.bytes.len()
            && received[self.contiguous / 8] & (1 << (self.contiguous % 8)) != 0
        {
            self.contiguous += 1;
        }
        if self.contiguous == self.bytes.len() {
            self.received = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_coverage_is_lazy_and_disappears_when_each_gap_closes() {
        let mut capture = Capture::default();
        assert!(capture.insert(0, b"ab"));
        assert!(capture.received.is_none());
        assert!(capture.insert(7, b"hij"));
        assert!(capture.insert(4, b"efghi"));
        assert_eq!(capture.prefix(), b"ab");
        assert!(capture.received.is_some());
        assert!(capture.insert(1, b"bcde"));
        assert_eq!(capture.prefix(), b"abcdefghij");
        assert!(capture.received.is_none());
        assert!(capture.insert(12, b"mn"));
        assert!(capture.insert(8, b"ijkl"));
        assert!(capture.insert(14, b"op"));
        assert_eq!(capture.prefix(), b"abcdefghijklmnop");
        assert!(capture.received.is_none());
    }

    #[test]
    fn growth_and_retransmissions_never_extend_the_capacity_past_the_limit() {
        let mut capture = Capture::default();
        let data: Vec<_> = (0..MAX_QUIC_CRYPTO_BYTES)
            .map(|offset| offset.to_le_bytes()[0])
            .collect();
        assert!(capture.insert(0, &data[..9000]));
        assert!(capture.insert(9000, &data[9000..9001]));
        for pos in (9001..data.len()).rev() {
            assert!(capture.insert(pos, &data[pos..=pos]));
        }
        assert_eq!(capture.prefix(), data);
        assert!(!capture.insert(data.len(), b"x"));
        assert!(!capture.insert(usize::MAX, b"x"));
        assert_eq!(capture.prefix(), data);
        assert!(capture.payload_capacity() <= MAX_QUIC_CRYPTO_BYTES);
        assert!(capture.received.is_none());
    }
}
