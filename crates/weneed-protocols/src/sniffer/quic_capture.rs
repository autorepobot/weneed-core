// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-flow CRYPTO capture. Each stream offset has one payload slot, including
//! when retransmissions use different fragment boundaries.

use super::MAX_QUIC_CRYPTO_BYTES;
use std::ops::Range;

const WORD_BITS: usize = 64;
const WORDS: usize = MAX_QUIC_CRYPTO_BYTES.div_ceil(WORD_BITS);

// Bit positions index stream offsets, independent of machine byte order.
#[derive(Clone, Debug)]
struct Bitmap([u64; WORDS]);

impl Bitmap {
    fn mark(&mut self, range: Range<usize>) {
        let first = range.start / WORD_BITS;
        let last = (range.end - 1) / WORD_BITS;
        let low = u64::MAX << (range.start % WORD_BITS);
        let high = u64::MAX >> ((WORD_BITS - 1) - (range.end - 1) % WORD_BITS);
        if first == last {
            self.0[first] |= low & high;
        } else {
            self.0[first] |= low;
            self.0[first + 1..last].fill(u64::MAX);
            self.0[last] |= high;
        }
    }

    /// End of a run of equal coverage bits, clipped to the requested interval.
    fn run_end(&self, mut pos: usize, limit: usize, present: bool) -> usize {
        while pos < limit {
            let word = self.0[pos / WORD_BITS];
            let matching = if present { word } else { !word };
            let shift = pos % WORD_BITS;
            let span = usize::try_from((matching >> shift).trailing_ones()).unwrap_or(WORD_BITS);
            pos += span;
            if span < WORD_BITS - shift {
                break;
            }
        }
        pos.min(limit)
    }
}

#[derive(Clone, Debug)]
enum Pending {
    // The first isolated fragment is packed immediately after the prefix.
    // When extending it, move it to its stream offset at most once.
    Tail(Range<usize>),
    Sparse(Box<Bitmap>),
}

#[derive(Clone, Debug, Default)]
pub(super) struct Capture {
    bytes: Vec<u8>,
    contiguous: usize,
    received: Option<Pending>,
}

impl Capture {
    pub(super) fn prefix(&self) -> &[u8] {
        &self.bytes[..self.contiguous]
    }

    #[cfg(test)]
    pub(super) fn payload_capacity(&self) -> usize {
        self.bytes.capacity()
    }

    fn reserve(&mut self, required: usize) {
        if required > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .clamp(required, MAX_QUIC_CRYPTO_BYTES);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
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
        let start = offset.max(self.contiguous);
        let data = &data[start - offset..];
        match self.received.take() {
            None => {
                self.reserve(self.contiguous + data.len());
                self.bytes.extend_from_slice(data);
                if start == self.contiguous {
                    self.contiguous = end;
                } else {
                    self.received = Some(Pending::Tail(start..end));
                }
            }
            Some(Pending::Tail(tail)) => self.insert_with_tail(tail, start..end, data),
            Some(Pending::Sparse(mask)) => self.insert_sparse(mask, start..end, data),
        }
        true
    }

    fn insert_with_tail(&mut self, tail: Range<usize>, input: Range<usize>, data: &[u8]) {
        if input.start >= tail.start && input.end <= tail.end {
            self.received = Some(Pending::Tail(tail));
            return;
        }
        let previous = self.bytes.len();
        let bound = tail.end.max(input.end);
        self.reserve(bound);
        self.bytes.resize(bound, 0);
        if previous < tail.end {
            self.bytes
                .copy_within(self.contiguous..previous, tail.start);
        }
        if input.end < tail.start && input.start == self.contiguous {
            self.contiguous = input.end;
            self.bytes[input].copy_from_slice(data);
            self.received = Some(Pending::Tail(tail));
            return;
        }
        if input.end < tail.start || input.start > tail.end {
            let mut mask = Box::new(Bitmap([0; WORDS]));
            mask.mark(tail);
            self.insert_sparse(mask, input, data);
            return;
        }
        // Joined or overlapping spans keep the bytes already received.
        if input.start < tail.start {
            self.bytes[input.start..tail.start].copy_from_slice(&data[..tail.start - input.start]);
        }
        if input.end > tail.end {
            self.bytes[tail.end..input.end].copy_from_slice(&data[tail.end - input.start..]);
        }
        let start = tail.start.min(input.start);
        if start == self.contiguous {
            self.contiguous = bound;
        } else {
            self.received = Some(Pending::Tail(start..bound));
        }
    }

    fn insert_sparse(&mut self, mut mask: Box<Bitmap>, input: Range<usize>, data: &[u8]) {
        if input.end > self.bytes.len() {
            self.reserve(input.end);
            self.bytes.resize(input.end, 0);
        }
        let mut pos = input.start;
        while pos < input.end {
            let start = mask.run_end(pos, input.end, true);
            pos = mask.run_end(start, input.end, false);
            self.bytes[start..pos].copy_from_slice(&data[start - input.start..pos - input.start]);
        }
        mask.mark(input);
        self.contiguous = mask.run_end(self.contiguous, self.bytes.len(), true);
        if self.contiguous < self.bytes.len() {
            self.received = Some(Pending::Sparse(mask));
        }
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

    #[test]
    fn a_lone_tail_uses_only_its_payload_and_no_bitmap() {
        let mut capture = Capture::default();
        let last = MAX_QUIC_CRYPTO_BYTES - 16;
        assert!(capture.insert(last, &[5; 16]));
        assert!(capture.insert(last + 3, &[5; 7]));
        assert_eq!(capture.payload_capacity(), 16);
        assert_eq!(capture.prefix(), b"");
        assert!(matches!(capture.received, Some(Pending::Tail(_))));
        assert!(capture.insert(0, &[3; 11]));
        assert_eq!(capture.prefix(), [3; 11]);
        assert!(capture.insert(11, &vec![4; last - 11]));
        assert_eq!(&capture.prefix()[last..], &[5; 16]);
        assert!(capture.received.is_none());
    }

    #[test]
    fn disjoint_ranges_survive_promotion_and_repeated_gaps() {
        let bytes = b"abcdefghijklmnopqrstuvwxyz";
        let mut capture = Capture::default();
        for range in [0..2, 8..12, 16..20] {
            assert!(capture.insert(range.start, &bytes[range]));
        }
        assert!(matches!(capture.received, Some(Pending::Sparse(_))));
        assert_eq!(capture.prefix(), b"ab");
        assert!(capture.insert(1, &bytes[1..8]));
        assert_eq!(capture.prefix(), &bytes[..12]);
        assert!(capture.insert(19, &bytes[19..]));
        assert!(capture.insert(12, &bytes[12..16]));
        assert_eq!(capture.prefix(), bytes);
        assert!(capture.received.is_none());
    }

    #[test]
    fn shuffled_intervals_match_independent_prefix_coverage() {
        const WIDTH: usize = 233;
        let bytes: Vec<_> = (0..WIDTH).map(|n| n.to_le_bytes()[0]).collect();
        for seed in 0..64_u32 {
            let mut cursor = seed;
            let mut next = || {
                cursor = cursor.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                usize::from(cursor.to_be_bytes()[0]) % WIDTH
            };
            let mut capture = Capture::default();
            let mut covered = [false; WIDTH];
            for _ in 0..128 {
                let start = next();
                let end = (start + 1 + next() % 23).min(WIDTH);
                assert!(capture.insert(start, &bytes[start..end]));
                covered[start..end].fill(true);
                let prefix = covered.iter().take_while(|flag| **flag).count();
                assert_eq!(capture.prefix(), &bytes[..prefix], "seed {seed}");
                assert!(capture.payload_capacity() <= MAX_QUIC_CRYPTO_BYTES);
            }
            assert!(capture.insert(0, &bytes));
            assert_eq!(capture.prefix(), bytes);
            assert!(capture.received.is_none());
        }
    }

    #[test]
    fn coverage_is_exact_across_word_and_capture_boundaries() {
        for base in [0, 63, 64, 65, 126, 128, MAX_QUIC_CRYPTO_BYTES - 130] {
            for width in [1, 2, 63, 64, 65, 128, 130] {
                let mut marks = Bitmap([0; WORDS]);
                let end = base + width;
                marks.mark(base..end);
                assert_eq!(marks.run_end(0, MAX_QUIC_CRYPTO_BYTES, false), base);
                assert_eq!(marks.run_end(base, MAX_QUIC_CRYPTO_BYTES, true), end);
                assert_eq!(marks.run_end(base, end - 1, true), end - 1);
                assert_eq!(
                    marks.run_end(end, MAX_QUIC_CRYPTO_BYTES, false),
                    MAX_QUIC_CRYPTO_BYTES
                );
            }
        }
    }
}
