// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{self, Read};

use crate::FlightError;

struct ReplaySegment {
    bytes: Vec<u8>,
    limit: usize,
}

pub(crate) struct ReplayPrefix {
    segments: VecDeque<ReplaySegment>,
    len: usize,
    limit: usize,
    segment_capacity: usize,
    reserved_payload_capacity: usize,
}

impl ReplayPrefix {
    pub(crate) fn new(limit: usize, requested_segment_capacity: usize) -> Self {
        Self {
            segments: VecDeque::new(),
            len: 0,
            limit,
            segment_capacity: requested_segment_capacity.min(limit),
            reserved_payload_capacity: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn append(&mut self, mut bytes: &[u8]) -> Result<(), FlightError> {
        let attempted = self.len.saturating_add(bytes.len());
        if attempted > self.limit {
            return Err(FlightError::ReplayLimitExceeded {
                limit: self.limit,
                attempted,
            });
        }

        while !bytes.is_empty() {
            let needs_segment = self
                .segments
                .back()
                .is_none_or(|segment| segment.bytes.len() == segment.limit);
            if needs_segment {
                self.segments
                    .try_reserve(1)
                    .map_err(|_| FlightError::AllocationFailed)?;
                let mut segment = Vec::new();
                let capacity = self
                    .segment_capacity
                    .min(self.limit - self.reserved_payload_capacity);
                segment
                    .try_reserve_exact(capacity)
                    .map_err(|_| FlightError::AllocationFailed)?;
                self.reserved_payload_capacity += capacity;
                self.segments.push_back(ReplaySegment {
                    bytes: segment,
                    limit: capacity,
                });
            }

            let Some(segment) = self.segments.back_mut() else {
                return Err(FlightError::AllocationFailed);
            };
            let take = segment
                .limit
                .saturating_sub(segment.bytes.len())
                .min(bytes.len());
            let Some((chunk, rest)) = bytes.split_at_checked(take) else {
                break;
            };
            segment.bytes.extend_from_slice(chunk);
            bytes = rest;
        }
        self.len = attempted;
        Ok(())
    }

    pub(crate) fn into_reader<R: Read>(self, live: R) -> FallbackReader<R> {
        FallbackReader {
            prefix: self.segments,
            prefix_offset: 0,
            prefix_remaining: self.len,
            live,
        }
    }

    #[cfg(test)]
    fn retained_payload_budget(&self) -> usize {
        debug_assert_eq!(
            self.reserved_payload_capacity,
            self.segments.iter().map(|segment| segment.limit).sum()
        );
        self.reserved_payload_capacity
    }
}

/// Reads every consumed target byte exactly once before continuing with the
/// still-live target reader.
pub struct FallbackReader<R> {
    prefix: VecDeque<ReplaySegment>,
    prefix_offset: usize,
    prefix_remaining: usize,
    live: R,
}

impl<R> FallbackReader<R> {
    #[must_use]
    pub fn replay_bytes_remaining(&self) -> usize {
        self.prefix_remaining
    }

    #[must_use]
    pub fn live_reader(&self) -> &R {
        &self.live
    }
}

impl<R: Read> Read for FallbackReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        while let Some(segment) = self.prefix.front() {
            if self.prefix_offset == segment.bytes.len() {
                self.prefix.pop_front();
                self.prefix_offset = 0;
                continue;
            }

            let Some(available) = segment.bytes.get(self.prefix_offset..) else {
                self.prefix.pop_front();
                self.prefix_offset = 0;
                continue;
            };
            let take = available.len().min(output.len());
            if let (Some(dst), Some(src)) = (output.get_mut(..take), available.get(..take)) {
                dst.copy_from_slice(src);
            }
            self.prefix_offset += take;
            self.prefix_remaining -= take;
            return Ok(take);
        }

        self.live.read(output)
    }
}

#[cfg(test)]
mod tests {
    use super::ReplayPrefix;

    #[test]
    fn one_byte_appends_use_bounded_fixed_segments() {
        let mut prefix = ReplayPrefix::new(4096, 256);
        for _ in 0..4096 {
            prefix.append(&[7]).unwrap();
        }
        assert_eq!(prefix.len(), 4096);
        assert_eq!(prefix.retained_payload_budget(), 4096);
        assert_eq!(prefix.segments.len(), 16);
    }

    #[test]
    fn final_segment_never_reserves_beyond_replay_limit() {
        let mut prefix = ReplayPrefix::new(1000, 256);
        prefix.append(&[7; 1000]).unwrap();
        assert_eq!(prefix.len(), 1000);
        assert_eq!(prefix.retained_payload_budget(), 1000);
        assert_eq!(prefix.segments.len(), 4);
        assert_eq!(prefix.segments.back().unwrap().limit, 232);
    }
}
