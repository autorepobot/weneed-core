use crate::range_set::RangeSet;

/// Indices below the frontier are either claimed or still implicit. Never
/// reclaim a closed half when the peer retransmits on a previously used ID.
#[derive(Default)]
pub(super) struct RemoteSlots {
    next: u64,
    gaps: RangeSet,
}

impl RemoteSlots {
    pub(super) fn claim(&mut self, index: u64) -> bool {
        if index < self.next {
            return !self.gaps.is_empty() && self.gaps.remove(index..index + 1);
        }
        if index > self.next {
            self.gaps.insert(self.next..index);
        }
        self.next = index + 1;
        true
    }

    pub(super) fn is_implicit(&self, index: u64) -> bool {
        self.gaps.contains(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_STREAM_COUNT;

    #[test]
    fn one_gap_represents_the_entire_unused_prefix() {
        let mut slots = RemoteSlots::default();
        let last = MAX_STREAM_COUNT - 1;
        assert!(slots.claim(last));
        assert_eq!(slots.gaps.len(), 1);
        assert!(slots.is_implicit(last - 1));
        assert!(slots.claim(1 << 36));
        assert_eq!(slots.gaps.len(), 2);
        for index in [0, 1 << 36, last - 1, last] {
            assert_eq!(slots.claim(index), index == 0 || index == last - 1);
            assert!(!slots.is_implicit(index));
            assert!(!slots.claim(index));
        }
    }

    #[test]
    fn sparse_claims_match_a_dense_table_across_permuted_replays() {
        let mut slots = RemoteSlots::default();
        let mut seen = [false; 257];
        for index in (0..514).map(|n| n * 131 % 257) {
            assert_eq!(slots.claim(index as u64), !seen[index]);
            seen[index] = true;
            for (i, &used) in seen.iter().enumerate() {
                assert_eq!(
                    slots.is_implicit(i as u64),
                    (i as u64) < slots.next && !used
                );
            }
        }
        assert!(slots.gaps.is_empty());
    }
}
